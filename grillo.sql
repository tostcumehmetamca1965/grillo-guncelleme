-- Grillo bulut veritabanı (Supabase). Yeni bir projede SQL Editor'de bir kez çalıştırılır.
create extension if not exists pgcrypto with schema extensions;

create table if not exists public.dukkan(
  id uuid primary key default gen_random_uuid(),
  ad text not null default 'Yeni dükkan',
  sahip uuid references auth.users on delete set null,
  cihaz_hash text unique not null,
  esle_kod text, esle_son timestamptz,
  son_gorulme timestamptz, surum text,
  durum jsonb not null default '{}'::jsonb,
  olusturma timestamptz not null default now());
create table if not exists public.dukkan_uye(
  dukkan uuid references public.dukkan on delete cascade,
  kullanici uuid references auth.users on delete cascade,
  rol text not null default 'yonetici', primary key(dukkan,kullanici));
create sequence if not exists public.kv_seq;
create table if not exists public.kv(
  dukkan uuid not null references public.dukkan on delete cascade,
  k text not null, v jsonb, ver bigint not null default 1,
  kaynak text not null default 'bulut',
  seq bigint not null default nextval('public.kv_seq'),
  t timestamptz not null default now(), primary key(dukkan,k));
create index if not exists kv_dukkan_seq on public.kv(dukkan,seq);
create table if not exists public.silinen(
  dukkan uuid not null references public.dukkan on delete cascade,
  k text not null, kaynak text not null default 'bulut',
  seq bigint not null default nextval('public.kv_seq'),
  t timestamptz not null default now(), primary key(dukkan,k));
create index if not exists silinen_dukkan_seq on public.silinen(dukkan,seq);
create table if not exists public.komut(
  id bigserial primary key,
  dukkan uuid not null references public.dukkan on delete cascade,
  tur text not null check (tur in ('guncelle','yedek')),
  durum text not null default 'bekliyor' check (durum in ('bekliyor','yapiliyor','tamam','hata')),
  sonuc text, olusturan uuid default auth.uid(),
  t timestamptz not null default now(), bitis timestamptz);

create or replace function public.kv_damga() returns trigger language plpgsql set search_path='' as $$
begin
  new.seq := nextval('public.kv_seq'); new.t := now();
  if coalesce(current_setting('grillo.kaynak', true),'') = 'kasa' then new.kaynak := 'kasa';
  elsif auth.uid() is not null then new.kaynak := 'bulut'; end if;
  return new;
end $$;
drop trigger if exists kv_damga on public.kv;
create trigger kv_damga before insert or update on public.kv for each row execute function public.kv_damga();

create or replace function public.kv_silindi() returns trigger language plpgsql security definer set search_path='' as $$
declare kyn text := case when coalesce(current_setting('grillo.kaynak', true),'') = 'kasa' then 'kasa' when auth.uid() is not null then 'bulut' else 'kasa' end;
begin
  if not exists (select 1 from public.dukkan where id = old.dukkan) then return old; end if;
  insert into public.silinen(dukkan,k,kaynak) values (old.dukkan,old.k,kyn)
  on conflict (dukkan,k) do update set kaynak=excluded.kaynak, seq=nextval('public.kv_seq'), t=now();
  return old;
end $$;
drop trigger if exists kv_silindi on public.kv;
create trigger kv_silindi after delete on public.kv for each row execute function public.kv_silindi();

create or replace function public.uye_mi(d uuid) returns boolean language sql stable security definer set search_path='' as $$
  select exists(select 1 from public.dukkan_uye where dukkan=d and kullanici=auth.uid()) $$;

alter table public.dukkan enable row level security;
alter table public.dukkan_uye enable row level security;
alter table public.kv enable row level security;
alter table public.silinen enable row level security;
alter table public.komut enable row level security;
drop policy if exists dukkan_oku on public.dukkan; create policy dukkan_oku on public.dukkan for select to authenticated using (public.uye_mi(id));
drop policy if exists dukkan_adi on public.dukkan; create policy dukkan_adi on public.dukkan for update to authenticated using (public.uye_mi(id)) with check (public.uye_mi(id));
drop policy if exists uye_oku on public.dukkan_uye; create policy uye_oku on public.dukkan_uye for select to authenticated using (kullanici=auth.uid());
drop policy if exists kv_oku on public.kv; create policy kv_oku on public.kv for select to authenticated using (public.uye_mi(dukkan));
drop policy if exists kv_ekle on public.kv; create policy kv_ekle on public.kv for insert to authenticated with check (public.uye_mi(dukkan));
drop policy if exists kv_guncelle on public.kv; create policy kv_guncelle on public.kv for update to authenticated using (public.uye_mi(dukkan)) with check (public.uye_mi(dukkan));
drop policy if exists kv_sil on public.kv; create policy kv_sil on public.kv for delete to authenticated using (public.uye_mi(dukkan));
drop policy if exists komut_oku on public.komut; create policy komut_oku on public.komut for select to authenticated using (public.uye_mi(dukkan));
drop policy if exists komut_ekle on public.komut; create policy komut_ekle on public.komut for insert to authenticated with check (public.uye_mi(dukkan) and durum='bekliyor');

grant usage on schema public to anon, authenticated;
grant select, insert, update, delete on public.kv to authenticated;
grant select, insert on public.komut to authenticated;
grant select on public.dukkan_uye to authenticated;
grant usage, select on sequence public.kv_seq, public.komut_id_seq to authenticated;
revoke select on public.dukkan from authenticated, anon;
grant select (id, ad, sahip, son_gorulme, surum, durum, olusturma) on public.dukkan to authenticated;
grant update (ad) on public.dukkan to authenticated;
revoke all on public.silinen from anon, authenticated;
revoke all on public.kv, public.komut, public.dukkan_uye from anon;

create or replace function public.cihaz_dukkan(p_anahtar text) returns public.dukkan language sql stable security definer set search_path='' as $$
  select * from public.dukkan where cihaz_hash = encode(extensions.digest(p_anahtar,'sha256'),'hex') $$;

create or replace function public.cihaz_kayit(p_anahtar text, p_ad text default null) returns json language plpgsql security definer set search_path='' as $$
declare d public.dukkan; kod text;
begin
  if length(coalesce(p_anahtar,'')) < 32 then raise exception 'gecersiz anahtar'; end if;
  d := public.cihaz_dukkan(p_anahtar);
  if d.id is null then
    insert into public.dukkan(cihaz_hash, ad) values (encode(extensions.digest(p_anahtar,'sha256'),'hex'), coalesce(nullif(p_ad,''),'Yeni dükkan')) returning * into d;
  end if;
  if d.sahip is not null then return json_build_object('dukkan', d.id, 'eslendi', true, 'ad', d.ad); end if;
  if d.esle_kod is null or d.esle_son < now() then
    kod := upper(substr(encode(extensions.gen_random_bytes(8),'hex'),1,4)||'-'||substr(encode(extensions.gen_random_bytes(8),'hex'),1,4));
    update public.dukkan set esle_kod=kod, esle_son=now()+interval '2 hours' where id=d.id;
  else kod := d.esle_kod; end if;
  return json_build_object('dukkan', d.id, 'eslendi', false, 'kod', kod, 'son', (select esle_son from public.dukkan where id=d.id));
end $$;

create or replace function public.dukkan_esle(p_kod text, p_ad text default null) returns json language plpgsql security definer set search_path='' as $$
declare d public.dukkan;
begin
  if auth.uid() is null then raise exception 'oturum gerekli'; end if;
  select * into d from public.dukkan where esle_kod = upper(trim(p_kod)) and esle_son > now() and sahip is null for update;
  if d.id is null then raise exception 'Kod geçersiz ya da süresi dolmuş'; end if;
  update public.dukkan set sahip=auth.uid(), esle_kod=null, esle_son=null, ad=coalesce(nullif(p_ad,''),ad) where id=d.id;
  insert into public.dukkan_uye(dukkan,kullanici,rol) values (d.id, auth.uid(), 'sahip') on conflict do nothing;
  return json_build_object('dukkan', d.id);
end $$;

create or replace function public.core_yaz(p_anahtar text, p_kayitlar jsonb) returns json language plpgsql security definer set search_path='' as $$
declare d public.dukkan; r jsonb; n int := 0;
begin
  d := public.cihaz_dukkan(p_anahtar);
  if d.id is null or d.sahip is null then raise exception 'cihaz eslenmemis'; end if;
  perform set_config('grillo.kaynak','kasa',true);
  for r in select * from jsonb_array_elements(p_kayitlar) loop
    if coalesce((r->>'sil')::boolean,false) then
      delete from public.kv where dukkan=d.id and k=r->>'k';
    else
      insert into public.kv(dukkan,k,v,kaynak) values (d.id, r->>'k', r->'v', 'kasa')
      on conflict (dukkan,k) do update set v=excluded.v, ver=public.kv.ver+1;
      delete from public.silinen where dukkan=d.id and k=r->>'k';
    end if;
    n := n + 1;
  end loop;
  perform set_config('grillo.kaynak','',true);
  return json_build_object('ok', true, 'yazilan', n);
end $$;

create or replace function public.core_cek(p_anahtar text, p_sonra bigint, p_surum text default null, p_durum jsonb default null) returns json language plpgsql security definer set search_path='' as $$
declare d public.dukkan; son bigint;
begin
  d := public.cihaz_dukkan(p_anahtar);
  if d.id is null then raise exception 'cihaz bulunamadi'; end if;
  update public.dukkan set son_gorulme=now(), surum=coalesce(p_surum,surum), durum=coalesce(p_durum,durum) where id=d.id;
  if d.sahip is null then return json_build_object('eslendi', false); end if;
  select coalesce(max(m),0) into son from (select max(seq) m from public.kv where dukkan=d.id union all select max(seq) from public.silinen where dukkan=d.id) x;
  return json_build_object('eslendi', true, 'son', son,
    'kayitlar', coalesce((select json_agg(json_build_object('k',k,'v',v,'seq',seq) order by seq) from (select k,v,seq from public.kv where dukkan=d.id and kaynak='bulut' and seq>p_sonra order by seq limit 1000) a),'[]'::json),
    'silinen', coalesce((select json_agg(json_build_object('k',k,'seq',seq)) from public.silinen where dukkan=d.id and kaynak='bulut' and seq>p_sonra),'[]'::json),
    'komutlar', coalesce((select json_agg(json_build_object('id',id,'tur',tur) order by id) from public.komut where dukkan=d.id and durum='bekliyor'),'[]'::json));
end $$;

create or replace function public.komut_bitir(p_anahtar text, p_id bigint, p_durum text, p_sonuc text) returns void language plpgsql security definer set search_path='' as $$
declare d public.dukkan;
begin
  d := public.cihaz_dukkan(p_anahtar);
  if d.id is null then raise exception 'cihaz bulunamadi'; end if;
  update public.komut set durum=p_durum, sonuc=p_sonuc, bitis=case when p_durum in ('tamam','hata') then now() end where id=p_id and dukkan=d.id;
end $$;

revoke all on function public.cihaz_dukkan(text) from public, anon, authenticated;
revoke all on function public.kv_silindi(), public.kv_damga() from public, anon, authenticated;
revoke all on function public.cihaz_kayit(text,text), public.core_yaz(text,jsonb), public.core_cek(text,bigint,text,jsonb), public.komut_bitir(text,bigint,text,text), public.dukkan_esle(text,text) from public;
grant execute on function public.cihaz_kayit(text,text), public.core_yaz(text,jsonb), public.core_cek(text,bigint,text,jsonb), public.komut_bitir(text,bigint,text,text) to anon, authenticated;
grant execute on function public.dukkan_esle(text,text) to authenticated;
revoke all on function public.uye_mi(uuid) from public, anon;
grant execute on function public.uye_mi(uuid) to authenticated;

do $$ begin
  begin alter publication supabase_realtime add table public.kv; exception when others then null; end;
end $$;
