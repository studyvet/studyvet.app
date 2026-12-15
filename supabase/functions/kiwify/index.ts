// Receptor dos avisos (webhooks) da Kiwify para o StudyVet Plantão.
// Segue https://docs.kiwify.com.br/api-reference/webhooks/receiving e /subscription-events:
//  - POST em JSON, com ?signature=<HMAC-SHA1 hex do corpo cru, chave = token do webhook>
//  - webhook_event_type: order_approved, order_refunded, chargeback, subscription_renewed,
//    subscription_late, subscription_canceled
//  - Subscription.customer_access.access_until diz até quando o cliente tem acesso.
// Segredo (Edge Function secrets): KIWIFY_TOKEN. Publicar sem verificação de JWT.
import { createClient } from "npm:@supabase/supabase-js@2.49.4";

const db = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);
const UM_ANO = 365 * 864e5;

async function hmacSha1Hex(chave: string, corpo: Uint8Array) {
  const k = await crypto.subtle.importKey("raw", new TextEncoder().encode(chave), { name: "HMAC", hash: "SHA-1" }, false, ["sign"]);
  const s = await crypto.subtle.sign("HMAC", k, corpo);
  return [...new Uint8Array(s)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function iguais(a: string, b: string) {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}

const pega = (o: any, ...caminhos: string[]) => {
  for (const c of caminhos) {
    const v = c.split(".").reduce((x, k) => (x == null ? x : x[k]), o);
    if (v != null && v !== "") return v;
  }
  return null;
};

export function decidir(p: any, agora = Date.now()) {
  const evento = String(p?.webhook_event_type ?? "").toLowerCase();
  const email = String(pega(p, "Customer.email", "customer.email") ?? "").trim().toLowerCase();
  const assinatura = pega(p, "subscription_id", "Subscription.id");
  const plano = pega(p, "Subscription.plan.name", "Product.product_name");
  const ate = pega(p, "Subscription.customer_access.access_until");
  const temAcesso = pega(p, "Subscription.customer_access.has_access");
  const ateData = ate ? new Date(ate) : null;
  const ateIso = ateData && !isNaN(ateData.getTime()) && ateData.getTime() > Date.UTC(2020, 0, 1) ? ateData.toISOString() : null;
  const agoraIso = new Date(agora).toISOString();

  switch (evento) {
    case "order_approved":
    case "subscription_renewed":
      return { evento, email, assinatura, plano, status: "ativo", expira_em: ateIso ?? new Date(agora + UM_ANO).toISOString() };
    case "order_refunded":
    case "chargeback":
      return { evento, email, assinatura, plano, status: "reembolsado", expira_em: agoraIso };
    case "subscription_canceled":
      // Reembolso chega como has_access=false; cancelamento comum mantém o período pago.
      if (temAcesso === false) return { evento, email, assinatura, plano, status: "reembolsado", expira_em: ateIso ?? agoraIso };
      return { evento, email, assinatura, plano, status: "cancelado", expira_em: ateIso };
    case "subscription_late":
      return { evento, email, assinatura, plano, status: "ativo", expira_em: ateIso };
    default:
      return { evento, email, assinatura, plano, status: null, expira_em: null };
  }
}

Deno.serve(async (req) => {
  if (req.method !== "POST") return new Response("ok");
  const bruto = new Uint8Array(await req.arrayBuffer());
  const token = (Deno.env.get("KIWIFY_TOKEN") ?? "").trim();
  const recebida = (new URL(req.url).searchParams.get("signature") ?? "").trim().toLowerCase();
  const ok = token.length >= 8 && iguais(await hmacSha1Hex(token, bruto), recebida);
  // Diagnóstico sem revelar o token: só tamanhos.
  const diag = ok ? "" : ` [token ${token.length} car., assinatura ${recebida.length} car.]`;

  let p: any = null;
  try { p = JSON.parse(new TextDecoder().decode(bruto)); } catch { /* corpo inválido */ }
  const d = p ? decidir(p) : null;
  await db.from("webhook_log").insert({ assinatura_ok: ok, evento: (d?.evento ?? "json invalido") + diag, email: d?.email || null, corpo: p });
  if (!ok) return new Response("assinatura invalida", { status: 401 });
  if (!d || !d.email || !d.status) return new Response("ignorado");

  // Depois de reembolso ou chargeback, só uma nova compra/renovação paga devolve o acesso
  // (no chargeback a Kiwify ainda manda subscription_canceled com has_access=true).
  if (d.evento === "subscription_canceled" || d.evento === "subscription_late") {
    const { data: atual } = await db.from("acessos").select("status").eq("email", d.email).maybeSingle();
    if (atual?.status === "reembolsado") return new Response("ok");
  }

  const linha: Record<string, unknown> = { email: d.email, status: d.status, atualizado_em: new Date().toISOString() };
  if (d.expira_em) linha.expira_em = d.expira_em;
  if (d.plano) linha.plano = d.plano;
  if (d.assinatura) linha.assinatura_id = d.assinatura;

  const { error } = d.expira_em
    ? await db.from("acessos").upsert(linha)
    : await db.from("acessos").update(linha).eq("email", d.email);
  if (error) {
    await db.from("webhook_log").insert({ assinatura_ok: ok, evento: "ERRO ao gravar acesso: " + error.message, email: d.email, corpo: null });
    return new Response("erro", { status: 500 });
  }
  return new Response("ok");
});
