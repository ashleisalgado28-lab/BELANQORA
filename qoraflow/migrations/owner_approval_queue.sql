create table public.qfe_proposals(
id uuid primary key default gen_random_uuid(),
organization_id uuid not null references public.qfe_organizations(id),
source_ref uuid not null,
title text not null check(char_length(btrim(title)) between 1 and 140),
summary text not null check(char_length(btrim(summary)) between 1 and 2000),
status text not null default 'pending' check(status in ('pending','approved','rejected')),
created_at timestamptz not null default now(),
decided_at timestamptz,
decided_by uuid references auth.users(id),
unique(organization_id,source_ref)
);
alter table public.qfe_proposals enable row level security;
revoke all on public.qfe_proposals from public,anon,authenticated;
grant select,update(status) on public.qfe_proposals to authenticated;
create policy qfe_proposal_read on public.qfe_proposals for select to authenticated using(exists(select 1 from public.qfe_memberships m where m.organization_id=qfe_proposals.organization_id and m.user_id=(select auth.uid()) and m.active and m.role in ('owner','manager')));
create policy qfe_proposal_decide on public.qfe_proposals for update to authenticated using(status='pending' and exists(select 1 from public.qfe_memberships m where m.organization_id=qfe_proposals.organization_id and m.user_id=(select auth.uid()) and m.active and m.role='owner')) with check(status in ('approved','rejected') and exists(select 1 from public.qfe_memberships m where m.organization_id=qfe_proposals.organization_id and m.user_id=(select auth.uid()) and m.active and m.role='owner'));
create function qfe_private.stamp_proposal_decision() returns trigger language plpgsql security invoker set search_path=pg_catalog as $$begin
if old.status <> 'pending' or new.status not in ('approved','rejected') or auth.uid() is null then raise exception 'Invalid proposal transition'; end if;
new.decided_at=now();new.decided_by=auth.uid();return new;end$$;
revoke all on function qfe_private.stamp_proposal_decision() from public,anon,authenticated;
create trigger qfe_proposal_stamp before update on public.qfe_proposals for each row execute function qfe_private.stamp_proposal_decision();
create trigger qfe_proposal_audit after insert or update on public.qfe_proposals for each row execute function qfe_private.log_operational_change();