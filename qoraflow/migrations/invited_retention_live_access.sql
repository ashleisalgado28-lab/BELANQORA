-- Invitation-only retention access. Existing rows unaffected. No billing operations.
revoke insert, update, delete on qoraflow.organizations from authenticated, anon;
revoke all on qoraflow.clients from authenticated, anon;
grant select (id, organization_id, name, last_visit, marketing_opt_in, created_at) on qoraflow.clients to authenticated;
grant insert (organization_id,name,last_visit,marketing_opt_in), update (name,last_visit,marketing_opt_in), delete on qoraflow.clients to authenticated;
create policy retention_nonanonymous on qoraflow.organizations as restrictive for all to authenticated using ((select auth.uid()) is not null and not coalesce(((select auth.jwt())->>'is_anonymous')::boolean,false)) with check ((select auth.uid()) is not null and not coalesce(((select auth.jwt())->>'is_anonymous')::boolean,false));
create policy retention_nonanonymous on qoraflow.clients as restrictive for all to authenticated using ((select auth.uid()) is not null and not coalesce(((select auth.jwt())->>'is_anonymous')::boolean,false)) with check ((select auth.uid()) is not null and not coalesce(((select auth.jwt())->>'is_anonymous')::boolean,false));
create function public.qf_live_organizations() returns table(id uuid,name text)
language sql stable security invoker set search_path='' as $$
 select o.id,o.name from qoraflow.organizations o
 where o.owner_id=(select auth.uid()) and not coalesce(((select auth.jwt())->>'is_anonymous')::boolean,false)
 order by o.name limit 100;
$$;
create function public.qf_live_clients(p_organization uuid) returns table(id uuid,alias text,last_visit date,marketing_opt_in boolean)
language sql stable security invoker set search_path='' as $$
 select c.id,c.name,c.last_visit,c.marketing_opt_in from qoraflow.clients c
 where c.organization_id=p_organization and exists(select 1 from qoraflow.organizations o where o.id=p_organization and o.owner_id=(select auth.uid()))
 and not coalesce(((select auth.jwt())->>'is_anonymous')::boolean,false)
 order by c.created_at desc,c.id limit 500;
$$;
create function public.qf_live_save_client(p_organization uuid,p_id uuid,p_alias text,p_last_visit date,p_opt_in boolean) returns uuid
language plpgsql security invoker set search_path='' as $$
declare v_id uuid;
begin
 if auth.uid() is null or coalesce((auth.jwt()->>'is_anonymous')::boolean,false) or not exists(select 1 from qoraflow.organizations o where o.id=p_organization and o.owner_id=auth.uid()) then
  raise exception 'Not authorized' using errcode='42501';
 end if;
 if p_alias is null or char_length(btrim(p_alias)) not between 1 and 80 or p_last_visit>current_date or p_opt_in is null then
  raise exception 'Invalid client record' using errcode='22023';
 end if;
 if p_id is null then
  insert into qoraflow.clients(organization_id,name,last_visit,marketing_opt_in) values(p_organization,btrim(p_alias),p_last_visit,p_opt_in) returning id into v_id;
 else
  update qoraflow.clients set name=btrim(p_alias),last_visit=p_last_visit,marketing_opt_in=p_opt_in where organization_id=p_organization and id=p_id returning id into v_id;
 end if;
 if v_id is null then raise exception 'Record not found or not authorized' using errcode='42501'; end if;
 return v_id;
end; $$;
create function public.qf_live_delete_client(p_organization uuid,p_id uuid) returns boolean
language plpgsql security invoker set search_path='' as $$
declare v_id uuid;
begin
 if auth.uid() is null or coalesce((auth.jwt()->>'is_anonymous')::boolean,false) or not exists(select 1 from qoraflow.organizations o where o.id=p_organization and o.owner_id=auth.uid()) then
  raise exception 'Not authorized' using errcode='42501';
 end if;
 delete from qoraflow.clients where organization_id=p_organization and id=p_id returning id into v_id;
 return v_id is not null;
end; $$;
revoke execute on function public.qf_live_organizations(),public.qf_live_clients(uuid),public.qf_live_save_client(uuid,uuid,text,date,boolean),public.qf_live_delete_client(uuid,uuid) from public,anon;
grant execute on function public.qf_live_organizations(),public.qf_live_clients(uuid),public.qf_live_save_client(uuid,uuid,text,date,boolean),public.qf_live_delete_client(uuid,uuid) to authenticated;
notify pgrst, 'reload schema';