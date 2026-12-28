-- Valor Honor: предметні таблиці. Кожен рядок належить статті (article_id) і успадковує її права.
create table public.countries (
  article_id uuid primary key references public.articles on delete cascade,
  official_name text, government_form text, population bigint check (population >= 0),
  area_km2 numeric check (area_km2 >= 0), flag_path text, coat_path text, anthem_path text
);
create table public.currencies (
  article_id uuid primary key references public.articles on delete cascade,
  code text, central_bank text, country_id uuid references public.countries
);
create table public.political_parties (
  article_id uuid primary key references public.articles on delete cascade,
  country_id uuid references public.countries, ideology text, founded_on date
);
create table public.characters (
  article_id uuid primary key references public.articles on delete cascade,
  born_on date, died_on date, birth_place text, office text,
  citizenship_id uuid references public.countries, party_id uuid references public.political_parties,
  check (died_on is null or born_on is null or died_on >= born_on)
);
create table public.country_leaders (
  id uuid primary key default gen_random_uuid(),
  article_id uuid not null references public.countries on delete cascade,
  character_id uuid not null references public.characters, title text not null, started_on date, ended_on date
);
create table public.parliament_members (
  id uuid primary key default gen_random_uuid(),
  article_id uuid not null references public.countries on delete cascade,
  character_id uuid not null references public.characters, party_id uuid references public.political_parties,
  chamber text, started_on date, ended_on date
);
create table public.character_positions (
  id uuid primary key default gen_random_uuid(),
  article_id uuid not null references public.characters on delete cascade,
  title text not null, organization_id uuid references public.articles, started_on date, ended_on date
);
create table public.character_awards (
  id uuid primary key default gen_random_uuid(),
  article_id uuid not null references public.characters on delete cascade,
  award_id uuid not null references public.articles, awarded_on date
);
create table public.historical_eras (
  article_id uuid primary key references public.articles on delete cascade,
  start_year int not null, end_year int, check (end_year is null or end_year >= start_year)
);
create table public.historical_events (
  article_id uuid primary key references public.articles on delete cascade,
  era_id uuid references public.historical_eras,
  category text not null default 'political' check (category in ('political','war','economic','technology','other')),
  starts_on date not null, ends_on date, check (ends_on is null or ends_on >= starts_on)
);
create table public.event_participants (
  article_id uuid not null references public.historical_events on delete cascade,
  participant_id uuid not null references public.articles on delete cascade,
  role text not null default 'participant', primary key (article_id, participant_id, role)
);
create table public.military_organizations (
  article_id uuid primary key references public.articles on delete cascade,
  country_id uuid references public.countries, parent_id uuid references public.military_organizations, branch text
);
create table public.military_ranks (
  id uuid primary key default gen_random_uuid(),
  article_id uuid not null references public.military_organizations on delete cascade,
  name text not null, level int not null
);
create table public.technologies (
  article_id uuid primary key references public.articles on delete cascade,
  category text, origin_country_id uuid references public.countries, developer text,
  created_on date, specs jsonb not null default '{}'
);
create table public.documents (
  article_id uuid primary key references public.articles on delete cascade,
  country_id uuid references public.countries, category text not null, issued_on date, legal_status text
);
create table public.organization_members (
  article_id uuid not null references public.articles on delete cascade,   -- організація або альянс
  member_id uuid not null references public.countries, joined_on date, left_on date,
  primary key (article_id, member_id)
);
create table public.diplomatic_relations (
  article_id uuid not null references public.countries on delete cascade,
  partner_id uuid not null references public.countries on delete cascade,
  status text not null, since date, primary key (article_id, partner_id), check (article_id <> partner_id)
);
create table public.sanctions (
  article_id uuid primary key references public.articles on delete cascade,
  imposer_id uuid not null references public.countries, target_id uuid not null references public.countries,
  starts_on date, ends_on date
);
create table public.economic_indicators (
  article_id uuid not null references public.countries on delete cascade,
  year int not null, indicator text not null, value numeric not null, unit text,
  primary key (article_id, year, indicator)
);
create table public.cities (
  article_id uuid primary key references public.articles on delete cascade,
  country_id uuid references public.countries, is_capital boolean not null default false,
  geom extensions.geometry(Point, 4326)
);
-- Території та історія кордонів: один рядок = геометрія, чинна у вказані роки
create table public.territories (
  id uuid primary key default gen_random_uuid(),
  article_id uuid not null references public.articles on delete cascade,
  name text not null, kind text not null default 'state',
  geom extensions.geometry(MultiPolygon, 4326) not null,
  valid_from int not null, valid_to int, check (valid_to is null or valid_to >= valid_from)
);
create index on public.territories using gist (geom);
create table public.maps (
  article_id uuid primary key references public.articles on delete cascade,
  kind text not null default 'political'
);
create table public.map_layers (
  id uuid primary key default gen_random_uuid(),
  article_id uuid not null references public.maps on delete cascade,
  name text not null, position int not null default 0, geojson_path text, style jsonb not null default '{}'
);
create table public.map_markers (
  id uuid primary key default gen_random_uuid(),
  article_id uuid not null references public.maps on delete cascade,
  layer_id uuid references public.map_layers on delete cascade,
  label text not null, target_id uuid references public.articles on delete set null,
  geom extensions.geometry(Point, 4326) not null
);

do $$ declare t text; begin
  foreach t in array array['countries','currencies','political_parties','characters','country_leaders','parliament_members',
    'character_positions','character_awards','historical_eras','historical_events','event_participants',
    'military_organizations','military_ranks','technologies','documents','organization_members',
    'diplomatic_relations','sanctions','economic_indicators','cities','territories','maps','map_layers','map_markers']
  loop
    execute format('alter table public.%I enable row level security', t);
    execute format('create policy read on public.%I for select to authenticated using (exists (select 1 from public.articles a where a.id = article_id))', t);
    execute format('create policy ins on public.%I for insert to authenticated with check (private.can_write_article(article_id))', t);
    execute format('create policy upd on public.%I for update to authenticated using (private.can_write_article(article_id)) with check (private.can_write_article(article_id))', t);
    execute format('create policy del on public.%I for delete to authenticated using (private.can_write_article(article_id))', t);
    execute format('create trigger audit after insert or update or delete on public.%I for each row execute function private.audit()', t);
    execute format('revoke all on public.%I from anon, authenticated', t);
    execute format('grant select, insert, update, delete on public.%I to authenticated', t);
    execute format('grant all on public.%I to service_role', t);
  end loop;
end $$;
