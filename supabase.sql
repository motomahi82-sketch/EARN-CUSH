-- ==========================================
-- EARN CUSH DATABASE
-- Initial secure database setup
-- ==========================================

create extension if not exists pgcrypto;

-- 1. ADMIN TABLE
create table if not exists public.admins (
  user_id uuid primary key references auth.users(id) on delete cascade,
  created_at timestamptz default now()
);

-- 2. USER PROFILES
create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  full_name text default '',
  phone text unique,
  role text not null default 'user'
    check (role in ('user','admin')),
  blocked boolean not null default false,
  created_at timestamptz default now()
);

-- 3. WALLETS
create table if not exists public.wallets (
  user_id uuid primary key references auth.users(id) on delete cascade,
  balance numeric(14,2) not null default 0
    check (balance >= 0),
  total_earned numeric(14,2) not null default 0,
  total_withdrawn numeric(14,2) not null default 0,
  updated_at timestamptz default now()
);

-- 4. WALLET TRANSACTIONS
create table if not exists public.transactions (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id),
  type text not null check (
    type in ('earning','withdrawal','refund','admin_credit','admin_debit')
  ),
  amount numeric(14,2) not null check (amount > 0),
  note text default '',
  reference_id uuid,
  created_at timestamptz default now()
);

-- 5. WITHDRAW REQUESTS
create table if not exists public.withdrawals (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id),
  amount numeric(14,2) not null check (amount >= 800),
  method text not null check (
    method in ('bKash','Nagad','Rocket','Upay')
  ),
  account_number text not null,
  status text not null default 'Pending'
    check (status in ('Pending','Approved','Rejected','Paid')),
  admin_note text default '',
  created_at timestamptz default now(),
  updated_at timestamptz default now()
);

-- 6. TASKS
create table if not exists public.tasks (
  id uuid primary key default gen_random_uuid(),
  title text not null,
  platform text not null,
  description text default '',
  task_link text default '',
  reward numeric(12,2) not null check (reward > 0),
  is_active boolean not null default true,
  created_at timestamptz default now()
);

-- 7. TASK SUBMISSIONS
create table if not exists public.task_submissions (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id),
  task_id uuid not null references public.tasks(id),
  proof text default '',
  status text not null default 'Pending'
    check (status in ('Pending','Approved','Rejected')),
  admin_note text default '',
  created_at timestamptz default now(),
  unique(user_id, task_id)
);

-- 8. REFERRALS
create table if not exists public.referrals (
  id uuid primary key default gen_random_uuid(),
  referrer_id uuid not null references auth.users(id),
  referred_id uuid not null unique references auth.users(id),
  reward numeric(12,2) not null default 77,
  status text not null default 'Pending'
    check (status in ('Pending','Approved','Rejected')),
  created_at timestamptz default now(),
  check (referrer_id <> referred_id)
);

-- 9. SETTINGS
create table if not exists public.settings (
  key text primary key,
  value jsonb not null default '{}'::jsonb,
  updated_at timestamptz default now()
);

insert into public.settings(key,value)
values
 ('minimum_withdrawal','800'::jsonb),
 ('referral_reward','77'::jsonb),
 ('website_notice','"Welcome to EARN CUSH"'::jsonb)
on conflict (key) do nothing;

-- ==========================================
-- ADMIN CHECK FUNCTION
-- ==========================================

create or replace function public.is_admin()
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select exists (
    select 1 from public.admins
    where user_id = (select auth.uid())
  );
$$;

-- ==========================================
-- NEW USER PROFILE + WALLET
-- ==========================================

create or replace function public.handle_new_user()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  insert into public.profiles(id, full_name)
  values (
    new.id,
    coalesce(new.raw_user_meta_data->>'full_name','')
  )
  on conflict (id) do nothing;

  insert into public.wallets(user_id)
  values (new.id)
  on conflict (user_id) do nothing;

  return new;
end;
$$;

drop trigger if exists on_auth_user_created on auth.users;

create trigger on_auth_user_created
after insert on auth.users
for each row execute function public.handle_new_user();

-- ==========================================
-- USER WITHDRAW REQUEST FUNCTION
-- Reserves funds atomically
-- ==========================================

create or replace function public.request_withdrawal(
  p_amount numeric,
  p_method text,
  p_account_number text
)
returns uuid
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_user uuid := auth.uid();
  v_id uuid;
begin
  if v_user is null then
    raise exception 'Please login first';
  end if;

  if p_amount < 800 then
    raise exception 'Minimum withdrawal is 800';
  end if;

  if p_method not in ('bKash','Nagad','Rocket','Upay') then
    raise exception 'Invalid payment method';
  end if;

  if p_account_number !~ '^[0-9]{11}$' then
    raise exception 'Invalid account number';
  end if;

  if exists (
    select 1 from public.profiles
    where id = v_user and blocked = true
  ) then
    raise exception 'Account blocked';
  end if;

  update public.wallets
  set balance = balance - p_amount,
      updated_at = now()
  where user_id = v_user
    and balance >= p_amount;

  if not found then
    raise exception 'Insufficient balance';
  end if;

  insert into public.withdrawals(
    user_id,amount,method,account_number
  )
  values(v_user,p_amount,p_method,p_account_number)
  returning id into v_id;

  insert into public.transactions(
    user_id,type,amount,note,reference_id
  )
  values(
    v_user,'withdrawal',p_amount,'Withdrawal requested',v_id
  );

  return v_id;
end;
$$;

-- ==========================================
-- ADMIN WITHDRAWAL STATUS FUNCTION
-- ==========================================

create or replace function public.admin_update_withdrawal(
  p_withdrawal_id uuid,
  p_status text,
  p_note text default ''
)
returns void
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_row public.withdrawals%rowtype;
begin
  if not public.is_admin() then
    raise exception 'Admin access required';
  end if;

  if p_status not in ('Approved','Rejected','Paid') then
    raise exception 'Invalid status';
  end if;

  select * into v_row
  from public.withdrawals
  where id = p_withdrawal_id
  for update;

  if not found then
    raise exception 'Withdrawal not found';
  end if;

  if v_row.status in ('Rejected','Paid') then
    raise exception 'Request already finalized';
  end if;

  if p_status = 'Paid' and v_row.status <> 'Approved' then
    raise exception 'Approve before marking Paid';
  end if;

  if p_status = 'Rejected' then
    update public.wallets
    set balance = balance + v_row.amount,
        updated_at = now()
    where user_id = v_row.user_id;

    insert into public.transactions(
      user_id,type,amount,note,reference_id
    )
    values(
      v_row.user_id,'refund',v_row.amount,
      'Withdrawal rejected - refund',v_row.id
    );
  end if;

  if p_status = 'Paid' then
    update public.wallets
    set total_withdrawn = total_withdrawn + v_row.amount,
        updated_at = now()
    where user_id = v_row.user_id;
  end if;

  update public.withdrawals
  set status = p_status,
      admin_note = p_note,
      updated_at = now()
  where id = p_withdrawal_id;
end;
$$;

-- ==========================================
-- RLS SECURITY
-- ==========================================

alter table public.admins enable row level security;
alter table public.profiles enable row level security;
alter table public.wallets enable row level security;
alter table public.transactions enable row level security;
alter table public.withdrawals enable row level security;
alter table public.tasks enable row level security;
alter table public.task_submissions enable row level security;
alter table public.referrals enable row level security;
alter table public.settings enable row level security;

-- ADMIN POLICIES
drop policy if exists "Admins can read admins" on public.admins;
create policy "Admins can read admins"
on public.admins for select
to authenticated
using (user_id = (select auth.uid()) or public.is_admin());

-- PROFILES
drop policy if exists "Read own or admin profiles" on public.profiles;
create policy "Read own or admin profiles"
on public.profiles for select
to authenticated
using (id = (select auth.uid()) or public.is_admin());

drop policy if exists "Update own profile" on public.profiles;
create policy "Update own profile"
on public.profiles for update
to authenticated
using (id = (select auth.uid()))
with check (id = (select auth.uid()));

-- WALLETS
drop policy if exists "Read own or admin wallets" on public.wallets;
create policy "Read own or admin wallets"
on public.wallets for select
to authenticated
using (user_id = (select auth.uid()) or public.is_admin());

-- TRANSACTIONS
drop policy if exists "Read own or admin transactions" on public.transactions;
create policy "Read own or admin transactions"
on public.transactions for select
to authenticated
using (user_id = (select auth.uid()) or public.is_admin());

-- WITHDRAWALS
drop policy if exists "Read own or admin withdrawals" on public.withdrawals;
create policy "Read own or admin withdrawals"
on public.withdrawals for select
to authenticated
using (user_id = (select auth.uid()) or public.is_admin());

-- TASKS
drop policy if exists "Read active tasks" on public.tasks;
create policy "Read active tasks"
on public.tasks for select
to authenticated
using (is_active = true or public.is_admin());

drop policy if exists "Admin manage tasks" on public.tasks;
create policy "Admin manage tasks"
on public.tasks for all
to authenticated
using (public.is_admin())
with check (public.is_admin());

-- TASK SUBMISSIONS
drop policy if exists "Read own or admin submissions" on public.task_submissions;
create policy "Read own or admin submissions"
on public.task_submissions for select
to authenticated
using (user_id = (select auth.uid()) or public.is_admin());

drop policy if exists "Submit own task" on public.task_submissions;
create policy "Submit own task"
on public.task_submissions for insert
to authenticated
with check (user_id = (select auth.uid()));

drop policy if exists "Admin review submissions" on public.task_submissions;
create policy "Admin review submissions"
on public.task_submissions for update
to authenticated
using (public.is_admin())
with check (public.is_admin());

-- REFERRALS
drop policy if exists "Read own referrals" on public.referrals;
create policy "Read own referrals"
on public.referrals for select
to authenticated
using (
  referrer_id = (select auth.uid())
  or referred_id = (select auth.uid())
  or public.is_admin()
);

-- SETTINGS
drop policy if exists "Read settings" on public.settings;
create policy "Read settings"
on public.settings for select
to authenticated
using (true);

drop policy if exists "Admin update settings" on public.settings;
create policy "Admin update settings"
on public.settings for all
to authenticated
using (public.is_admin())
with check (public.is_admin());

-- ==========================================
-- FUNCTION PERMISSIONS
-- ==========================================

revoke all on function public.request_withdrawal(numeric,text,text) from public;
grant execute on function public.request_withdrawal(numeric,text,text) to authenticated;

revoke all on function public.admin_update_withdrawal(uuid,text,text) from public;
grant execute on function public.admin_update_withdrawal(uuid,text,text) to authenticated;

revoke all on function public.is_admin() from public;
grant execute on function public.is_admin() to authenticated;

-- ==========================================
-- END EARN CUSH DATABASE SETUP
-- ==========================================
