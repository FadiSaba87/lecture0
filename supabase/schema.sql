-- Proxi database schema (Supabase / Postgres)
-- Run this in the Supabase SQL editor, or via `supabase db push`.

-- ============================================================
-- 1. PROFILES
-- Extends Supabase's built-in auth.users with app-specific fields.
-- Sensitive fields (full_name, age, photo_url, bio) are protected
-- by row-level security below — they are never readable by another
-- user until a match exists.
-- ============================================================
create table profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  nickname text,                     -- optional, shown pre-match if you want any surface identity
  full_name text,
  age int check (age >= 18),
  photo_url text,
  bio text,
  created_at timestamptz default now()
);

alter table profiles enable row level security;

-- Everyone can see their own full profile.
create policy "own profile is fully visible"
  on profiles for select
  using (auth.uid() = id);

-- Others can only see full profile fields after a match exists.
-- (Policy created further down, once the `matches` table exists —
-- see section 5.)

create policy "users can update their own profile"
  on profiles for update
  using (auth.uid() = id);


-- ============================================================
-- 2. BLOCKS
-- Created before LOCATIONS because the nearby-users lookup below
-- needs this table to already exist.
-- ============================================================
create table blocks (
  blocker_id uuid references profiles(id) on delete cascade,
  blocked_id uuid references profiles(id) on delete cascade,
  created_at timestamptz default now(),
  primary key (blocker_id, blocked_id)
);

alter table blocks enable row level security;

create policy "users manage their own blocks"
  on blocks for all
  using (auth.uid() = blocker_id);


-- ============================================================
-- 3. LOCATIONS
-- Kept separate from profiles so it can have its own tighter
-- access rules and be updated frequently without touching
-- profile data.
-- ============================================================
create extension if not exists postgis;

create table locations (
  user_id uuid primary key references profiles(id) on delete cascade,
  geog geography(Point, 4326) not null,   -- store as lat/lng point
  radius_m int not null default 500,      -- this user's discovery radius, in meters
  discoverable boolean not null default true,
  updated_at timestamptz default now()
);

alter table locations enable row level security;

create policy "users manage their own location"
  on locations for all
  using (auth.uid() = user_id);

-- Nearby lookup: returns other discoverable users within the
-- CALLER's radius, with distance only — never raw coordinates.
create or replace function nearby_users(max_results int default 20)
returns table (user_id uuid, distance_m float)
language sql
security definer
as $$
  select l2.user_id, st_distance(l1.geog, l2.geog) as distance_m
  from locations l1
  join locations l2 on l2.user_id != l1.user_id
  where l1.user_id = auth.uid()
    and l2.discoverable = true
    and st_dwithin(l1.geog, l2.geog, l1.radius_m)
    and not exists (
      select 1 from blocks
      where (blocker_id = auth.uid() and blocked_id = l2.user_id)
         or (blocker_id = l2.user_id and blocked_id = auth.uid())
    )
  order by distance_m
  limit max_results;
$$;


-- ============================================================
-- 4. POKES
-- ============================================================
create type poke_status as enum ('pending', 'accepted', 'declined');

create table pokes (
  id uuid primary key default gen_random_uuid(),
  sender_id uuid references profiles(id) on delete cascade,
  receiver_id uuid references profiles(id) on delete cascade,
  status poke_status not null default 'pending',
  created_at timestamptz default now(),
  responded_at timestamptz,
  unique (sender_id, receiver_id)   -- one active poke per direction
);

alter table pokes enable row level security;

create policy "users see pokes they sent or received"
  on pokes for select
  using (auth.uid() = sender_id or auth.uid() = receiver_id);

create policy "users can send pokes"
  on pokes for insert
  with check (auth.uid() = sender_id);

-- Only the receiver can accept or decline.
create policy "receiver can respond to a poke"
  on pokes for update
  using (auth.uid() = receiver_id);


-- ============================================================
-- 5. MATCHES
-- Created automatically when a poke is accepted (see trigger below).
-- Only a match row unlocks full profile visibility (see policy above).
-- ============================================================
create table matches (
  id uuid primary key default gen_random_uuid(),
  user_a_id uuid references profiles(id) on delete cascade,
  user_b_id uuid references profiles(id) on delete cascade,
  poke_id uuid references pokes(id),
  created_at timestamptz default now(),
  unique (user_a_id, user_b_id)
);

alter table matches enable row level security;

create policy "users see their own matches"
  on matches for select
  using (auth.uid() = user_a_id or auth.uid() = user_b_id);

-- Others can only see full profile fields after a match exists.
-- (Declared here, not in section 1, because it depends on this table.)
create policy "matched profiles are visible"
  on profiles for select
  using (
    exists (
      select 1 from matches
      where (user_a_id = auth.uid() and user_b_id = profiles.id)
         or (user_b_id = auth.uid() and user_a_id = profiles.id)
    )
  );

create or replace function handle_poke_accept()
returns trigger
language plpgsql
security definer
as $$
begin
  if new.status = 'accepted' and old.status != 'accepted' then
    insert into matches (user_a_id, user_b_id, poke_id)
    values (new.sender_id, new.receiver_id, new.id)
    on conflict do nothing;
    new.responded_at = now();
  elsif new.status = 'declined' and old.status != 'declined' then
    new.responded_at = now();
  end if;
  return new;
end;
$$;

create trigger on_poke_status_change
  before update on pokes
  for each row
  execute function handle_poke_accept();


-- ============================================================
-- 6. MESSAGES (chat, unlocked only after a match)
-- ============================================================
create table messages (
  id uuid primary key default gen_random_uuid(),
  match_id uuid references matches(id) on delete cascade,
  sender_id uuid references profiles(id),
  body text,
  photo_url text,
  created_at timestamptz default now()
);

alter table messages enable row level security;

create policy "users read messages in their own matches"
  on messages for select
  using (
    exists (
      select 1 from matches
      where matches.id = messages.match_id
        and (matches.user_a_id = auth.uid() or matches.user_b_id = auth.uid())
    )
  );

create policy "users send messages in their own matches"
  on messages for insert
  with check (
    auth.uid() = sender_id
    and exists (
      select 1 from matches
      where matches.id = messages.match_id
        and (matches.user_a_id = auth.uid() or matches.user_b_id = auth.uid())
    )
  );
