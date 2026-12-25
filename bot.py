# bot.py — Key system estilo Luarmor (bot de Discord + API de validación)
# Instalar:  pip install -U discord.py aiohttp
import io, os, secrets, sqlite3, time
from datetime import datetime, timezone
import aiohttp, discord
from discord import app_commands
from discord.ext import commands
from aiohttp import web

# ── Variables de entorno ────────────────────────────────────────────
TOKEN          = os.environ["DISCORD_TOKEN"]          # token del bot
PORT           = int(os.environ.get("PORT", "8080"))  # puerto de la API
DB_PATH        = os.environ.get("DB_PATH", "keys.db")
ADMIN_IDS      = {int(x) for x in os.environ.get("ADMIN_IDS", "").replace(" ", "").split(",") if x}
MANAGER_ROLE_ID = int(os.environ.get("MANAGER_ROLE_ID", "0") or 0)
BUYER_ROLE_ID   = int(os.environ.get("BUYER_ROLE_ID", "0") or 0)
LOADER_URL      = os.environ.get("LOADER_URL", "")     # URL "raw" de loader.lua (opcional)

# ── Base de datos ───────────────────────────────────────────────────
db = sqlite3.connect(DB_PATH)
db.row_factory = sqlite3.Row
db.execute("PRAGMA journal_mode=WAL")
db.executescript("""
CREATE TABLE IF NOT EXISTS keys (
  key          TEXT PRIMARY KEY,
  discord_id   INTEGER,
  hwid         TEXT,
  note         TEXT,
  created_at   INTEGER NOT NULL,
  key_days     INTEGER,      -- duración en días (el reloj arranca con el primer redeem/uso)
  activated_at INTEGER,
  expires_at   INTEGER,      -- NULL = sin caducidad
  revoked      INTEGER NOT NULL DEFAULT 0,
  executions   INTEGER NOT NULL DEFAULT 0,
  last_seen    INTEGER
);
""")
db.commit()

ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"   # sin I, O, 0, 1 (evita confusiones al teclearla)

def now(): return int(time.time())
def get_key(k):
    return db.execute("SELECT * FROM keys WHERE key = ?", (k.strip().upper(),)).fetchone() if k else None

def gen_key():
    while True:
        k = "LRM-" + "-".join("".join(secrets.choice(ALPHABET) for _ in range(4)) for _ in range(4))
        if get_key(k) is None: return k

def fmt(ts):
    return "sin caducidad" if not ts else datetime.fromtimestamp(ts, timezone.utc).strftime("%d/%m/%Y %H:%M UTC")

def status_of(r):
    if r["revoked"]: return "revocada"
    if r["expires_at"] and now() >= r["expires_at"]: return "expirada"
    if r["activated_at"] is None and r["key_days"]: return "sin activar"
    return "activa"

def _update(row, changes: dict):
    cols = ", ".join(f"{k} = ?" for k in changes)
    db.execute(f"UPDATE keys SET {cols} WHERE key = ?", (*changes.values(), row["key"]))

# ── Validación de keys (la usa la API) ──────────────────────────────
def authenticate(key, hwid="", discord_id=None):
    row = get_key(key)
    if row is None:            return {"valid": False, "reason": "invalid_key"}
    if row["revoked"]:         return {"valid": False, "reason": "revoked"}
    t = now()
    if row["expires_at"] and t >= row["expires_at"]:
        return {"valid": False, "reason": "expired"}

    changes = {}
    if discord_id and row["discord_id"] is None:
        changes["discord_id"] = discord_id
    hwid = (hwid or "").strip()
    if hwid:
        if row["hwid"] is None:        changes["hwid"] = hwid
        elif row["hwid"] != hwid:      return {"valid": False, "reason": "hwid_mismatch"}
    if row["activated_at"] is None and row["key_days"]:
        changes["activated_at"] = t
        changes["expires_at"] = t + row["key_days"] * 86400
    if changes: _update(row, changes)

    db.execute("UPDATE keys SET executions = executions + 1, last_seen = ? WHERE key = ?", (t, row["key"]))
    db.commit()
    row = get_key(row["key"])
    return {
        "valid": True,
        "key": row["key"],
        "discord_id": str(row["discord_id"]) if row["discord_id"] else None,
        "note": row["note"] or "",
        "expires_at": row["expires_at"],
        "seconds_left": (row["expires_at"] - t) if row["expires_at"] else None,
        "executions": row["executions"],
    }

# ── API HTTP ────────────────────────────────────────────────────────
async def api_auth(request: web.Request):
    q = request.query
    did = q.get("discord_id", "")
    return web.json_response(authenticate(q.get("key", ""), q.get("hwid", ""),
                                          int(did) if did.isdigit() else None))

async def start_api():
    app = web.Application()
    app.router.add_get("/health", lambda r: web.json_response({"ok": True}))
    app.router.add_get("/v1/auth", api_auth)
    runner = web.AppRunner(app); await runner.setup()
    await web.TCPSite(runner, "0.0.0.0", PORT).start()

# ── Bot de Discord ──────────────────────────────────────────────────
def is_manager(user) -> bool:
    if user.id in ADMIN_IDS: return True
    if isinstance(user, discord.Member):
        if user.guild_permissions.administrator: return True
        if MANAGER_ROLE_ID and any(r.id == MANAGER_ROLE_ID for r in user.roles): return True
    return False

def key_embed(row):
    e = discord.Embed(title="🔑 Key", description=f"`{row['key']}`", color=0x5865F2)
    e.add_field(name="Estado", value=status_of(row))
    e.add_field(name="HWID", value=f"`{row['hwid']}`" if row["hwid"] else "sin vincular")
    e.add_field(name="Discord", value=f"<@{row['discord_id']}>" if row["discord_id"] else "sin vincular")
    e.add_field(name="Caduca", value=fmt(row["expires_at"]))
    e.add_field(name="Usos", value=str(row["executions"]))
    if row["note"]: e.add_field(name="Nota", value=row["note"])
    return e

class KeyBot(commands.Bot):
    def __init__(self):
        super().__init__(command_prefix="!", intents=discord.Intents.default())
    async def setup_hook(self):
        await start_api()
        await self.tree.sync()
        print(f"Bot listo · API escuchando en el puerto {PORT}")

bot = KeyBot()

@bot.tree.command(name="whitelist", description="Genera una key y se la envía por DM al usuario")
@app_commands.describe(usuario="Usuario de Discord", dias="Días de duración (0 = para siempre)", nota="Nota interna")
async def whitelist(interaction: discord.Interaction, usuario: discord.User, dias: int = 30, nota: str = ""):
    if not is_manager(interaction.user):
        return await interaction.response.send_message("❌ Solo los managers pueden usar este comando.", ephemeral=True)
    key = gen_key()
    db.execute("INSERT INTO keys (key, discord_id, note, created_at, key_days) VALUES (?,?,?,?,?)",
               (key, usuario.id, nota or None, now(), dias if dias > 0 else None))
    db.commit()
    row = get_key(key)
    embed = key_embed(row)
    embed.title = "🎉 ¡Has sido añadido!"
    embed.description = (f"Tu key: `{key}`\n"
                         f"Ponla en la primera línea del loader: `script_key = \"{key}\"`\n"
                         f"Después ejecuta `/redeem {key}` en el servidor.")
    dm_ok = True
    try: await usuario.send(embed=embed)
    except discord.Forbidden: dm_ok = False
    await interaction.response.send_message(
        f"✅ Key para {usuario.mention}: `{key}`" + ("" if dm_ok else " (no pude enviar DM, pásasela tú)"),
        ephemeral=True)

@bot.tree.command(name="redeem", description="Vincula una key a tu cuenta de Discord y te da el rol")
async def redeem(interaction: discord.Interaction, clave: str):
    row = get_key(clave)
    if row is None:  return await interaction.response.send_message("❌ Esa key no existe.", ephemeral=True)
    if row["revoked"]: return await interaction.response.send_message("❌ Esa key está revocada.", ephemeral=True)
    t = now()
    if row["expires_at"] and t >= row["expires_at"]:
        return await interaction.response.send_message("❌ Esa key ha expirado.", ephemeral=True)
    if row["discord_id"] and row["discord_id"] != interaction.user.id:
        return await interaction.response.send_message("❌ Esa key ya está vinculada a otro usuario.", ephemeral=True)
    changes = {"discord_id": interaction.user.id}
    if row["activated_at"] is None and row["key_days"]:
        changes["activated_at"] = t
        changes["expires_at"] = t + row["key_days"] * 86400
    _update(row, changes); db.commit()
    extra = ""
    if BUYER_ROLE_ID and isinstance(interaction.user, discord.Member) and interaction.guild:
        role = interaction.guild.get_role(BUYER_ROLE_ID)
        if role:
            try:
                await interaction.user.add_roles(role); extra = f"\nRol {role.mention} añadido."
            except discord.Forbidden:
                extra = "\n⚠️ No pude darte el rol (pon el rol del bot por encima del rol de comprador)."
    row = get_key(row["key"])
    await interaction.response.send_message(
        f"✅ Key vinculada a tu cuenta.{extra}\nCaduca: {fmt(row['expires_at'])}", ephemeral=True)

@bot.tree.command(name="resethwid", description="Libera el HWID de tu key para usarla en otro dispositivo")
async def resethwid(interaction: discord.Interaction, clave: str):
    row = get_key(clave)
    if row is None: return await interaction.response.send_message("❌ Esa key no existe.", ephemeral=True)
    if not (is_manager(interaction.user) or row["discord_id"] == interaction.user.id):
        return await interaction.response.send_message("❌ Esa key no es tuya (usa `/redeem` primero).", ephemeral=True)
    db.execute("UPDATE keys SET hwid = NULL WHERE key = ?", (row["key"],)); db.commit()
    await interaction.response.send_message(
        f"✅ HWID liberado. Al ejecutar de nuevo con `{row['key']}` se vinculará el dispositivo actual.", ephemeral=True)

@bot.tree.command(name="script", description="Recibe tu loader con la key ya puesta (o la instrucción para pegarla)")
async def script_cmd(interaction: discord.Interaction, clave: str = ""):
    row = get_key(clave) if clave else db.execute(
        "SELECT * FROM keys WHERE discord_id = ? AND revoked = 0 ORDER BY created_at DESC LIMIT 1",
        (interaction.user.id,)).fetchone()
    if row is None:
        return await interaction.response.send_message("❌ No encontré tu key. Usa `/redeem clave` primero.", ephemeral=True)
    if not (is_manager(interaction.user) or row["discord_id"] == interaction.user.id):
        return await interaction.response.send_message("❌ Esa key no es tuya.", ephemeral=True)
    if not LOADER_URL:
        return await interaction.response.send_message(
            f"✅ Tu key: `{row['key']}`\nPonla arriba en tu loader: `script_key = \"{row['key']}\"`", ephemeral=True)
    async with aiohttp.ClientSession() as s:
        async with s.get(LOADER_URL) as r: loader = await r.text()
    contenido = f'script_key = "{row["key"]}"\n' + loader
    await interaction.response.defer(ephemeral=True)
    await interaction.followup.send(
        content=f"📄 Tu loader con la key incluida (estado: {status_of(row)}).",
        file=discord.File(io.BytesIO(contenido.encode()), filename="loader.lua"), ephemeral=True)

@bot.tree.command(name="keyinfo", description="Muestra la información de una key")
async def keyinfo(interaction: discord.Interaction, clave: str):
    row = get_key(clave)
    if row is None: return await interaction.response.send_message("❌ Esa key no existe.", ephemeral=True)
    if not (is_manager(interaction.user) or row["discord_id"] == interaction.user.id):
        return await interaction.response.send_message("❌ Esa key no es tuya.", ephemeral=True)
    await interaction.response.send_message(embed=key_embed(row), ephemeral=True)

@bot.tree.command(name="mykeys", description="Lista tus keys")
async def mykeys(interaction: discord.Interaction):
    rows = db.execute("SELECT * FROM keys WHERE discord_id = ? ORDER BY created_at DESC", (interaction.user.id,)).fetchall()
    if not rows:
        return await interaction.response.send_message("No tienes keys. Usa `/redeem` o pídele una al admin.", ephemeral=True)
    lines = [f"`{r['key']}` · {status_of(r)} · caduca: {fmt(r['expires_at'])}" for r in rows[:15]]
    await interaction.response.send_message(embed=discord.Embed(title="Tus keys", description="\n".join(lines), color=0x5865F2), ephemeral=True)

@bot.tree.command(name="revoke", description="Revoca una key (admin)")
async def revoke(interaction: discord.Interaction, clave: str):
    if not is_manager(interaction.user):
        return await interaction.response.send_message("❌ Solo los managers pueden usar este comando.", ephemeral=True)
    row = get_key(clave)
    if row is None: return await interaction.response.send_message("❌ Esa key no existe.", ephemeral=True)
    db.execute("UPDATE keys SET revoked = 1 WHERE key = ?", (row["key"],)); db.commit()
    await interaction.response.send_message(f"🚫 Key `{row['key']}` revocada.", ephemeral=True)

@bot.tree.command(name="extend", description="Añade días a una key (admin)")
async def extend(interaction: discord.Interaction, clave: str, dias: int):
    if not is_manager(interaction.user):
        return await interaction.response.send_message("❌ Solo los managers pueden usar este comando.", ephemeral=True)
    row = get_key(clave)
    if row is None: return await interaction.response.send_message("❌ Esa key no existe.", ephemeral=True)
    t = now()
    base = row["expires_at"] if row["expires_at"] and row["expires_at"] > t else t
    nuevo = base + dias * 86400
    db.execute("UPDATE keys SET expires_at = ?, activated_at = COALESCE(activated_at, ?) WHERE key = ?",
               (nuevo, t, row["key"])); db.commit()
    await interaction.response.send_message(f"⏱️ Key `{row['key']}` ampliada {dias} días. Caduca: {fmt(nuevo)}", ephemeral=True)

@bot.tree.command(name="stats", description="Estadísticas del sistema de keys")
async def stats(interaction: discord.Interaction):
    rows = db.execute("SELECT * FROM keys").fetchall()
    conteo = {}
    for r in rows: conteo[status_of(r)] = conteo.get(status_of(r), 0) + 1
    e = discord.Embed(title="📊 Estadísticas", color=0x5865F2)
    e.add_field(name="Total", value=str(len(rows)))
    for s in ("activa", "sin activar", "expirada", "revocada"):
        e.add_field(name=s.capitalize(), value=str(conteo.get(s, 0)))
    e.add_field(name="Ejecuciones", value=str(sum(r["executions"] for r in rows)))
    await interaction.response.send_message(embed=e, ephemeral=True)

if __name__ == "__main__":
    bot.run(TOKEN)
