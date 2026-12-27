import { createHmac, randomBytes } from "crypto";
import { requireToken } from "../lib/token";

export default async function handler(req, res) {
  const missing = ["PLAYFAB_TITLE_ID", "PLAYFAB_SECRET_KEY", "PHOTON_NONCE_SECRET"].filter((n) => !process.env[n]);
  if (req.method !== "POST") return res.status(405).json({ ok: false, reason: "method", missing });
  if (!requireToken(req)) return res.status(401).json({ ok: false, reason: "unauthorized" });

  const title = process.env.PLAYFAB_TITLE_ID;
  const playFabSecret = process.env.PLAYFAB_SECRET_KEY;
  const nonceSecret = process.env.PHOTON_NONCE_SECRET;
  if (missing.length) return res.status(500).json({ ok: false, reason: "misconfigured" });

  const ticket = String(req.body?.sessionTicket || "");
  if (!ticket || ticket.length > 2048) return res.status(400).json({ ok: false, reason: "bad body" });

  try {
    const r = await fetch(`https://${title}.playfabapi.com/Server/AuthenticateSessionTicket`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-SecretKey": playFabSecret },
      body: JSON.stringify({ SessionTicket: ticket }),
    });
    const j: any = await r.json();
    const data = j?.data;
    const user = data?.UserInfo;

    if (!r.ok || !user?.PlayFabId || data.IsSessionTicketExpired) {
      return res.status(401).json({ ok: false, reason: "invalid session" });
    }
    if (user.TitleInfo?.isBanned) return res.status(403).json({ ok: false, reason: "banned" });

    const payload = Buffer.from(
      JSON.stringify({
        sub: user.PlayFabId,
        exp: Math.floor(Date.now() / 1000) + 60,
        jti: randomBytes(16).toString("hex"),
      })
    ).toString("base64url");
    const signature = createHmac("sha256", nonceSecret).update(payload).digest("base64url");

    res.setHeader("Cache-Control", "no-store");
    return res.status(200).json({ ok: true, nonce: `${payload}.${signature}` });
  } catch {
    return res.status(502).json({ ok: false, reason: "playfab unreachable" });
  }
}
