-- QoraFlow Enterprise phase 1: invite-only operational sandbox.
create schema if not exists qfe_private;
revoke all on schema qfe_private from public, anon, authenticated;
create extension if not exists btree_gist with schema extensions;

create table public.qfe_organizations (
 id uuid primary key default gen_random_uuid(),
 name text not null check (char_length(btrim(name)) between 1 and 120),
 created_at timestamptz not null default now()
);
create table public.qfe_memberships (
 organization_id uuid not null references public.qfe_organizations(id) on delete restrict,
 user_id uuid not null references auth.users(id) on delete cascade,
 role text not null check (role in ('owner','manager','viewer')),
 active boolean not null default true,
 created_at timestamptz not null default now(),
 primary key (organization_id,user_id)
);
create index qfe_memberships_user_idx on public.qfe_memberships(user_id,organization_id) where active;
create table public.qfe_departments (
 id uuid primary key default gen_random_uuid(),
 organization_id uuid not null references public.qfe_organizations(id),
 name text not null check (char_length(btrim(name)) between 1 and 80),
 active boolean not null default true,
 created_at timestamptz not null default now(),
 unique(organization_id,id)
);
create index qfe_departments_org_idx on public.qfe_departments(organization_id);
create table public.qfe_associates (
 id uuid primary key default gen_random_uuid(),
 organization_id uuid not null references public.qfe_organizations(id),
 department_id uuid not null,
 display_name text not null check (char_length(btrim(display_name)) between 1 and 80),
 active boolean not null default true,
 created_at timestamptz not null default now(),
 unique(organization_id,id),
 foreign key (organization_id,department_id) references public.qfe_departments(organization_id,id)
);
create index qfe_associates_dept_idx on public.qfe_associates(organization_id,department_id);
create table public.qfe_shifts (
 id uuid primary key default gen_random_uuid(),
 organization_id uuid not null references public.qfe_organizations(id),
 associate_id uuid not null,
 starts_at timestamptz not null,
 ends_at timestamptz not null,
 status text not null default 'scheduled' check (status in ('scheduled','cancelled')),
 created_at timestamptz not null default now(),
 foreign key (organization_id,associate_id) references public.qfe_associates(organization_id,id),
 check (ends_at>starts_at and ends_at-starts_at<=interval '24 hours'),
 exclude using gist (organization_id with =,associate_id with =,tstzrange(starts_at,ends_at,'[)') with &&) where (status='scheduled')
);
create index qfe_shifts_org_start_idx on public.qfe_shifts(organization_id,starts_at);
create index qfe_shifts_associate_idx on public.qfe_shifts(organization_id,associate_id);
create table public.qfe_tasks (
 id uuid primary key default gen_random_uuid(),
 organization_id uuid not null references public.qfe_organizations(id),
 title text not null check (char_length(btrim(title)) between 1 and 160),
 status text not null default 'open' check (status in ('open','completed','cancelled')),
 created_at timestamptz not null default now()
);
create index qfe_tasks_org_idx on public.qfe_tasks(organization_id,status);
create table public.qfe_audit_log (
 id uuid primary key default gen_random_uuid(),
 organization_id uuid not null references public.qfe_organizations(id),
 actor_id uuid references auth.users(id) on delete set null,
 entity text not null,
 record_id uuid not null,
 action text not null check (action in ('INSERT','UPDATE')),
 occurred_at timestamptz not null default now()
);
create index qfe_audit_log_org_time_idx on public.qfe_audit_log(organization_id,occurred_at desc);
create index qfe_audit_log_actor_idx on public.qfe_audit_log(actor_id);

-- Authentication is not authorization. Memberships are provisioned only by the backend administrator.
alter table public.qfe_organizations enable row level security;
alter table public.qfe_memberships enable row level security;
alter table public.qfe_departments enable row level security;
alter table public.qfe_associates enable row level security;
alter table public.qfe_shifts enable row level security;
alter table public.qfe_tasks enable row level security;
alter table public.qfe_audit_log enable row level security;

revoke all on public.qfe_organizations,public.qfe_memberships,public.qfe_departments,public.qfe_associates,public.qfe_shifts,public.qfe_tasks,public.qfe_audit_log from public,anon,authenticated;
grant select on public.qfe_organizations,public.qfe_memberships,public.qfe_departments,public.qfe_associates,public.qfe_shifts,public.qfe_tasks,public.qfe_audit_log to authenticated;
grant insert(organization_id,name) on public.qfe_departments to authenticated;
grant update(name,active) on public.qfe_departments to authenticated;
grant insert(organization_id,department_id,display_name) on public.qfe_associates to authenticated;
grant update(department_id,display_name,active) on public.qfe_associates to authenticated;
grant insert(organization_id,associate_id,starts_at,ends_at) on public.qfe_shifts to authenticated;
grant update(associate_id,starts_at,ends_at,status) on public.qfe_shifts to authenticated;
grant insert(organization_id,title) on public.qfe_tasks to authenticated;
grant update(title,status) on public.qfe_tasks to authenticated;

create policy qfe_self_membership on public.qfe_memberships for select to authenticated
 using (user_id=(select auth.uid()) and active and coalesce((auth.jwt()->>'is_anonymous')::boolean,false)=false);
create policy qfe_org_read on public.qfe_organizations for select to authenticated
 using (exists(select 1 from public.qfe_memberships m where m.organization_id=qfe_organizations.id and m.user_id=(select auth.uid()) and m.active));
do $ddl$
declare tbl text;
begin
 foreach tbl in array array['qfe_departments','qfe_associates','qfe_shifts','qfe_tasks'] loop
  execute format('create policy qfe_read on public.%I for select to authenticated using (exists(select 1 from public.qfe_memberships m where m.organization_id=%I.organization_id and m.user_id=(select auth.uid()) and m.active))',tbl,tbl);
  execute format('create policy qfe_create on public.%I for insert to authenticated with check (exists(select 1 from public.qfe_memberships m where m.organization_id=%I.organization_id and m.user_id=(select auth.uid()) and m.active and m.role in (''owner'',''manager'')))',tbl,tbl);
  execute format('create policy qfe_edit on public.%I for update to authenticated using (exists(select 1 from public.qfe_memberships m where m.organization_id=%I.organization_id and m.user_id=(select auth.uid()) and m.active and m.role in (''owner'',''manager''))) with check (exists(select 1 from public.qfe_memberships m where m.organization_id=%I.organization_id and m.user_id=(select auth.uid()) and m.active and m.role in (''owner'',''manager'')))',tbl,tbl,tbl);
 end loop;
end $ddl$;
create policy qfe_audit_read on public.qfe_audit_log for select to authenticated
 using (exists(select 1 from public.qfe_memberships m where m.organization_id=qfe_audit_log.organization_id and m.user_id=(select auth.uid()) and m.active and m.role in ('owner','manager')));

-- Internal trigger, not exposed to API. Logs operation/actor/record id only, never confidential contents.
create function qfe_private.log_operational_change() returns trigger
language plpgsql security definer set search_path = pg_catalog
as $fn$
begin
 insert into public.qfe_audit_log(organization_id,actor_id,entity,record_id,action)
 values(new.organization_id,auth.uid(),tg_table_name,new.id,tg_op);
 return new;
end $fn$;
revoke all on function qfe_private.log_operational_change() from public,anon,authenticated;
create trigger qfe_departments_audit after insert or update on public.qfe_departments for each row execute function qfe_private.log_operational_change();
create trigger qfe_associates_audit after insert or update on public.qfe_associates for each row execute function qfe_private.log_operational_change();
create trigger qfe_shifts_audit after insert or update on public.qfe_shifts for each row execute function qfe_private.log_operational_change();
create trigger qfe_tasks_audit after insert or update on public.qfe_tasks for each row execute function qfe_private.log_operational_change();
