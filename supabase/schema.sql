-- StudyVet Plantão · banco de acesso à versão completa
-- Rodar uma vez no SQL Editor do Supabase.

create table if not exists public.acessos (
  email        text primary key,
  status       text not null default 'ativo',      -- ativo | cancelado | reembolsado
  expira_em    timestamptz not null,
  plano        text,
  assinatura_id text,
  atualizado_em timestamptz not null default now()
);

create table if not exists public.webhook_log (
  id           bigint generated always as identity primary key,
  recebido_em  timestamptz not null default now(),
  assinatura_ok boolean not null,
  evento       text,
  email        text,
  corpo        jsonb
);

alter table public.acessos enable row level security;
alter table public.webhook_log enable row level security;

-- Cada pessoa logada só enxerga a própria linha. Ninguém escreve pelo site:
-- só o receptor da Kiwify, que usa a chave de serviço.
drop policy if exists "ver o proprio acesso" on public.acessos;
create policy "ver o proprio acesso" on public.acessos
  for select to authenticated
  using (email = lower(auth.jwt() ->> 'email'));

create or replace function public.tem_acesso()
returns boolean language sql stable security definer set search_path = public as $$
  select exists (
    select 1 from public.acessos
    where email = lower(auth.jwt() ->> 'email')
      and status in ('ativo', 'cancelado')
      and expira_em > now()
  );
$$;
grant execute on function public.tem_acesso() to authenticated;

-- Arquivo do app completo fica num bucket privado.
insert into storage.buckets (id, name, public) values ('app', 'app', false)
  on conflict (id) do update set public = false;

drop policy if exists "baixar app com acesso" on storage.objects;
create policy "baixar app com acesso" on storage.objects
  for select to authenticated
  using (bucket_id = 'app' and public.tem_acesso());

-- Projetos novos do Supabase não dão essas permissões sozinhos.
grant usage on schema public to service_role, authenticated, anon;
grant all on public.acessos, public.webhook_log to service_role;
grant usage, select on all sequences in schema public to service_role;
grant select on public.acessos to authenticated;
