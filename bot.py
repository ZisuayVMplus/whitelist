import os
from datetime import datetime, timedelta, timezone
import discord
from discord import app_commands
from discord.ext import commands

import db
import security

PUBLIC_SERVER_URL = os.environ["PUBLIC_SERVER_URL"].rstrip("/")
HWID_RESET_COOLDOWN_HOURS = int(os.environ.get("HWID_RESET_COOLDOWN_HOURS", "24"))


async def is_bot_admin(interaction: discord.Interaction) -> bool:
    if not interaction.guild or not isinstance(interaction.user, discord.Member):
        return False
    if interaction.user.guild_permissions.administrator:
        return True
    pool = db.get_pool()
    row = await pool.fetchrow(
        "SELECT admin_role_id FROM guild_settings WHERE guild_id = $1",
        interaction.guild.id,
    )
    if not row:
        return False
    return any(role.id == row["admin_role_id"] for role in interaction.user.roles)


class RedeemKeyModal(discord.ui.Modal, title="Redeem Whitelist Key"):
    key_input = discord.ui.TextInput(
        label="ใส่คีย์ของคุณ",
        placeholder="วางคีย์ที่ได้รับจากแอดมิน",
        min_length=4,
        max_length=128,
    )

    async def on_submit(self, interaction: discord.Interaction) -> None:
        await interaction.response.defer(ephemeral=True)
        raw_key = str(self.key_input.value).strip()
        k_hash = security.hash_key(raw_key)
        pool = db.get_pool()

        row = await pool.fetchrow("SELECT * FROM keys WHERE key_hash = $1", k_hash)
        if not row:
            await interaction.followup.send("ไม่พบคีย์นี้ในระบบ", ephemeral=True)
            return
        if row["is_revoked"]:
            await interaction.followup.send("คีย์นี้ถูกยกเลิกแล้ว", ephemeral=True)
            return
        if row["expires_at"] and row["expires_at"] < datetime.now(timezone.utc):
            await interaction.followup.send("คีย์นี้หมดอายุแล้ว", ephemeral=True)
            return
        if row["discord_user_id"] and row["discord_user_id"] != interaction.user.id:
            await interaction.followup.send("คีย์นี้ถูกผูกกับบัญชี Discord อื่นไปแล้ว", ephemeral=True)
            return

        await pool.execute(
            "UPDATE keys SET discord_user_id = $1 WHERE id = $2",
            interaction.user.id,
            row["id"],
        )
        await interaction.followup.send(
            f"Redeem สำเร็จ! ผูกคีย์ `{row['key_preview']}` กับบัญชีของคุณแล้ว กด **Get Script** ได้เลย",
            ephemeral=True,
        )


class WhitelistPanelView(discord.ui.View):
    def __init__(self) -> None:
        super().__init__(timeout=None)

    @discord.ui.button(
        label="Get Script",
        style=discord.ButtonStyle.success,
        custom_id="wl:get_script",
    )
    async def get_script(
        self, interaction: discord.Interaction, button: discord.ui.Button
    ) -> None:
        await interaction.response.defer(ephemeral=True)
        pool = db.get_pool()
        row = await pool.fetchrow(
            """
            SELECT * FROM keys
            WHERE discord_user_id = $1 AND is_revoked = FALSE
              AND (expires_at IS NULL OR expires_at > NOW())
            ORDER BY created_at DESC LIMIT 1
            """,
            interaction.user.id,
        )
        if not row:
            await interaction.followup.send(
                "คุณยังไม่มีคีย์ที่ใช้งานได้ กรุณากด **Redeem Key** ก่อน", ephemeral=True
            )
            return

        # สร้าง loader token ใหม่แบบหมุนเวียน (ไม่ต้องเก็บ raw Base85 key ใน DB)
        loader_token = security.generate_base85_key(32)
        await pool.execute(
            "UPDATE keys SET token_hash = $1 WHERE id = $2",
            security.hash_key(loader_token),
            row["id"],
        )

        # ถ้า token มี backtick ใช้ code block 4 ตัวกัน Discord Markdown เพี้ยน
        snippet = (
            f'getgenv().SCRIPT_KEY = "{loader_token}"\n'
            f'loadstring(game:HttpGet("{PUBLIC_SERVER_URL}/loader.lua"))()'
        )
        await interaction.followup.send(
            f"Loader สำหรับคุณ (Token เดิมจะถูกยกเลิกอัตโนมัติทุกครั้งที่กดรับใหม่):\n````lua\n{snippet}\n````",
            ephemeral=True,
        )

    @discord.ui.button(
        label="Reset HWID",
        style=discord.ButtonStyle.primary,
        custom_id="wl:reset_hwid",
    )
    async def reset_hwid(
        self, interaction: discord.Interaction, button: discord.ui.Button
    ) -> None:
        await interaction.response.defer(ephemeral=True)
        pool = db.get_pool()
        row = await pool.fetchrow(
            """
            SELECT * FROM keys
            WHERE discord_user_id = $1 AND is_revoked = FALSE
              AND (expires_at IS NULL OR expires_at > NOW())
            ORDER BY created_at DESC LIMIT 1
            """,
            interaction.user.id,
        )
        if not row:
            await interaction.followup.send("ไม่พบคีย์ที่ผูกกับบัญชีของคุณ", ephemeral=True)
            return

        now = datetime.now(timezone.utc)
        if row["last_reset_at"]:
            next_allowed = row["last_reset_at"] + timedelta(hours=HWID_RESET_COOLDOWN_HOURS)
            if now < next_allowed:
                ts = int(next_allowed.timestamp())
                await interaction.followup.send(
                    f"ยังรีเซ็ต HWID ไม่ได้ รีเซ็ตได้อีกครั้ง <t:{ts}:R>", ephemeral=True
                )
                return

        await pool.execute(
            """
            UPDATE keys
            SET hwid_hash = NULL, hwid_reset_count = hwid_reset_count + 1, last_reset_at = NOW()
            WHERE id = $1
            """,
            row["id"],
        )
        await interaction.followup.send(
            "รีเซ็ต HWID เรียบร้อยแล้ว การรันสคริปต์ครั้งถัดไปจะผูกเครื่องใหม่อัตโนมัติ",
            ephemeral=True,
        )

    @discord.ui.button(
        label="Redeem Key",
        style=discord.ButtonStyle.secondary,
        custom_id="wl:redeem_key",
    )
    async def redeem_key(
        self, interaction: discord.Interaction, button: discord.ui.Button
    ) -> None:
        await interaction.response.send_modal(RedeemKeyModal())


class WhitelistBot(commands.Bot):
    def __init__(self) -> None:
        intents = discord.Intents.default()
        super().__init__(command_prefix="!", intents=intents)

    async def setup_hook(self) -> None:
        self.add_view(WhitelistPanelView())
        await self.tree.sync()


bot = WhitelistBot()


@bot.tree.command(name="admin_role", description="ตั้งค่า Role ที่มีสิทธิ์ใช้คำสั่งแอดมิน")
@app_commands.describe(role="Role สำหรับแอดมิน")
async def admin_role(interaction: discord.Interaction, role: discord.Role) -> None:
    if not interaction.guild or not isinstance(interaction.user, discord.Member):
        await interaction.response.send_message("ใช้ได้เฉพาะในเซิร์ฟเวอร์เท่านั้น", ephemeral=True)
        return
    if not interaction.user.guild_permissions.administrator:
        await interaction.response.send_message(
            "ต้องมีสิทธิ์ Administrator ของเซิร์ฟเวอร์เท่านั้น", ephemeral=True
        )
        return

    pool = db.get_pool()
    await pool.execute(
        """
        INSERT INTO guild_settings (guild_id, admin_role_id)
        VALUES ($1, $2)
        ON CONFLICT (guild_id)
        DO UPDATE SET admin_role_id = EXCLUDED.admin_role_id, updated_at = NOW()
        """,
        interaction.guild.id,
        role.id,
    )
    await interaction.response.send_message(
        f"ตั้งค่า Admin Role เป็น {role.mention} เรียบร้อยแล้ว", ephemeral=True
    )


@bot.tree.command(name="setup", description="ส่งแผงปุ่ม Whitelist Panel")
async def setup_panel(interaction: discord.Interaction) -> None:
    if not await is_bot_admin(interaction):
        await interaction.response.send_message("คุณไม่มีสิทธิ์ใช้คำสั่งนี้", ephemeral=True)
        return
    embed = discord.Embed(
        title="Whitelist Control Panel",
        description="กด **Redeem Key** เพื่อผูกคีย์, **Get Script** เพื่อรับ Loader, หรือ **Reset HWID** เพื่อย้ายเครื่อง",
        color=discord.Color.blue(),
    )
    await interaction.response.send_message("สร้างแผงเรียบร้อย", ephemeral=True)
    await interaction.channel.send(embed=embed, view=WhitelistPanelView())


@bot.tree.command(name="genkey", description="สร้างคีย์ Base85 แบบสุ่ม 32 ตัวอักษร")
@app_commands.describe(days="จำนวนวันใช้งาน (0 = ถาวร)")
async def genkey(interaction: discord.Interaction, days: int = 30) -> None:
    if not await is_bot_admin(interaction):
        await interaction.response.send_message("คุณไม่มีสิทธิ์ใช้คำสั่งนี้", ephemeral=True)
        return
    await interaction.response.defer(ephemeral=True)
    raw_key = security.generate_base85_key(32)
    expires_at = (
        datetime.now(timezone.utc) + timedelta(days=days) if days > 0 else None
    )
    pool = db.get_pool()
    await pool.execute(
        """
        INSERT INTO keys (key_hash, key_preview, expires_at, created_by)
        VALUES ($1, $2, $3, $4)
        """,
        security.hash_key(raw_key),
        security.mask_key(raw_key),
        expires_at,
        interaction.user.id,
    )
    exp_text = f"{days} วัน" if days > 0 else "ถาวร"
    await interaction.followup.send(
        f"สร้างคีย์ Base85 (32 ตัว, {exp_text}) สำเร็จ:\n````\n{raw_key}\n````\n(แสดงครั้งเดียว กรุณาเก็บไว้ให้ดี)",
        ephemeral=True,
    )


@bot.tree.command(name="custom_key", description="สร้างคีย์กำหนดเองและผูกกับผู้ใช้")
@app_commands.describe(
    key="ชื่อคีย์ที่ต้องการสร้างเอง",
    user="ผู้ใช้ Discord ที่จะผูกคีย์ (ไม่ใส่ก็ได้)",
    days="จำนวนวันใช้งาน (0 = ถาวร)",
)
async def custom_key(
    interaction: discord.Interaction,
    key: str,
    user: discord.Member | None = None,
    days: int = 30,
) -> None:
    if not await is_bot_admin(interaction):
        await interaction.response.send_message("คุณไม่มีสิทธิ์ใช้คำสั่งนี้", ephemeral=True)
        return
    await interaction.response.defer(ephemeral=True)
    clean_key = key.strip()
    if len(clean_key) < 4 or len(clean_key) > 128:
        await interaction.followup.send("ความยาวคีย์ควรอยู่ระหว่าง 4-128 ตัวอักษร", ephemeral=True)
        return
    expires_at = (
        datetime.now(timezone.utc) + timedelta(days=days) if days > 0 else None
    )
    pool = db.get_pool()
    try:
        await pool.execute(
            """
            INSERT INTO keys (key_hash, key_preview, discord_user_id, expires_at, created_by)
            VALUES ($1, $2, $3, $4, $5)
            """,
            security.hash_key(clean_key),
            security.mask_key(clean_key),
            user.id if user else None,
            expires_at,
            interaction.user.id,
        )
    except Exception:
        await interaction.followup.send("คีย์นี้ซ้ำในระบบหรือบันทึกไม่สำเร็จ", ephemeral=True)
        return

    owner_text = user.mention if user else "ยังไม่ผูกผู้ใช้"
    exp_text = f"{days} วัน" if days > 0 else "ถาวร"
    await interaction.followup.send(
        f"สร้าง Custom Key สำเร็จ ({owner_text}, {exp_text}):\n````\n{clean_key}\n````",
        ephemeral=True,
    )
