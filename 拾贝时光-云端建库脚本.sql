-- ============================================================
-- 拾贝时光 · 云端建库脚本（Supabase「SQL Editor」里整段粘贴执行一次即可）
-- 作用：建 6 张表 + 6 个受控接口；anon key 只能调接口，读不到表
-- ============================================================

create extension if not exists pgcrypto with schema extensions;

-- 1) 管理员（总账号）
create table if not exists public.app_admin(
  id int primary key default 1,
  username text not null,
  pwd_hash text not null,
  created_at timestamptz not null default now()
);

-- 2) 子账号
create table if not exists public.app_accounts(
  username text primary key,
  pwd_hash text not null,
  enabled boolean not null default true,
  created_at timestamptz not null default now(),
  last_login_at timestamptz
);

-- 3) 每个子账号的权限（按人配置）
create table if not exists public.app_perms(
  username text primary key references public.app_accounts(username) on delete cascade,
  practice boolean not null default true,
  daily    boolean not null default true,
  quiz     boolean not null default true,
  wrong    boolean not null default true
);

-- 4) 每个子账号的做题进度（换设备可续做）
create table if not exists public.app_state(
  username text primary key references public.app_accounts(username) on delete cascade,
  answers jsonb not null default '{}'::jsonb,
  wrong   jsonb not null default '[]'::jsonb,
  seen    jsonb not null default '{}'::jsonb,
  texts   jsonb not null default '{}'::jsonb,
  updated_at timestamptz not null default now()
);

-- 5) 答题流水（用于统计使用情况）
create table if not exists public.app_events(
  id bigserial primary key,
  username text not null,
  qid text not null,
  ok boolean not null,
  ts timestamptz not null default now()
);
create index if not exists app_events_u_ts on public.app_events(username, ts desc);

-- 6) 登录令牌（30 天有效，可强制下线）
create table if not exists public.app_tokens(
  token text primary key,
  username text not null,
  role text not null,
  created_at timestamptz not null default now(),
  expires_at timestamptz not null
);
create index if not exists app_tokens_user on public.app_tokens(username);

-- 锁表：网页端（anon）只能走下面的函数，直接读表一律拒绝
alter table public.app_admin    enable row level security;
alter table public.app_accounts enable row level security;
alter table public.app_perms    enable row level security;
alter table public.app_state    enable row level security;
alter table public.app_events   enable row level security;
alter table public.app_tokens   enable row level security;
revoke all on public.app_admin, public.app_accounts, public.app_perms,
              public.app_state, public.app_events, public.app_tokens
  from anon, authenticated;

-- ------------------------------------------------------------
-- 接口 1：连通性检测
-- ------------------------------------------------------------
create or replace function public.app_ping()
returns jsonb language sql security definer set search_path = public, extensions as $$
  select jsonb_build_object('ok', true, 'initialized', (select count(*) > 0 from public.app_admin));
$$;

-- ------------------------------------------------------------
-- 接口 2：首次初始化总账号（表里已有管理员时拒绝）
-- ------------------------------------------------------------
create or replace function public.app_init(p_user text, p_pwd text)
returns jsonb language plpgsql security definer set search_path = public, extensions as $$
begin
  if exists (select 1 from public.app_admin) then
    return jsonb_build_object('ok', false, 'msg', '云端已初始化，不能重复设置');
  end if;
  if length(coalesce(p_pwd, '')) < 6 then
    return jsonb_build_object('ok', false, 'msg', '密码至少 6 位');
  end if;
  if coalesce(trim(p_user), '') = '' then
    return jsonb_build_object('ok', false, 'msg', '请填写总账号名');
  end if;
  insert into public.app_admin(id, username, pwd_hash)
  values (1, trim(p_user), crypt(p_pwd, gen_salt('bf')));
  return jsonb_build_object('ok', true);
end $$;

-- ------------------------------------------------------------
-- 接口 3：登录（总账号 / 子账号共用）
-- ------------------------------------------------------------
create or replace function public.app_login(p_user text, p_pwd text)
returns jsonb language plpgsql security definer set search_path = public, extensions as $$
declare
  v_hash text; v_role text; v_enabled boolean; v_tok text;
  v_perms jsonb; v_state jsonb;
begin
  p_user := trim(coalesce(p_user, ''));
  if p_user = '' or coalesce(p_pwd, '') = '' then
    return jsonb_build_object('ok', false, 'msg', '请输入账号和密码');
  end if;

  select pwd_hash into v_hash from public.app_admin where username = p_user;
  if v_hash is not null then
    if crypt(p_pwd, v_hash) <> v_hash then
      return jsonb_build_object('ok', false, 'msg', '账号或密码错误');
    end if;
    v_role := 'admin';
    v_perms := null;
    v_state := null;
  else
    select a.pwd_hash, a.enabled into v_hash, v_enabled
      from public.app_accounts a where a.username = p_user;
    if v_hash is null or crypt(p_pwd, v_hash) <> v_hash then
      return jsonb_build_object('ok', false, 'msg', '账号或密码错误');
    end if;
    if not v_enabled then
      return jsonb_build_object('ok', false, 'msg', '该账号已被老师停用，请联系老师恢复');
    end if;
    v_role := 'user';
    update public.app_accounts set last_login_at = now() where username = p_user;

    v_perms := coalesce(
      (select jsonb_build_object('practice', practice, 'daily', daily, 'quiz', quiz, 'wrong', wrong)
         from public.app_perms where username = p_user),
      '{"practice":true,"daily":true,"quiz":true,"wrong":true}'::jsonb);
    v_state := coalesce(
      (select jsonb_build_object('answers', answers, 'wrong', wrong, 'seen', seen, 'texts', texts)
         from public.app_state where username = p_user), null);
  end if;

  v_tok := replace(gen_random_uuid()::text, '-', '');
  insert into public.app_tokens(token, username, role, expires_at)
  values (v_tok, p_user, v_role, now() + interval '30 days');

  return jsonb_build_object('ok', true, 'role', v_role, 'username', p_user,
                            'token', v_tok, 'perms', v_perms, 'state', v_state);
end $$;

-- ------------------------------------------------------------
-- 接口 4：用令牌恢复会话 / 刷新权限
-- ------------------------------------------------------------
create or replace function public.app_me(p_token text)
returns jsonb language plpgsql security definer set search_path = public, extensions as $$
declare v_user text; v_role text;
begin
  select username, role into v_user, v_role
    from public.app_tokens where token = p_token and expires_at > now();
  if v_user is null then
    return jsonb_build_object('ok', false, 'msg', '登录已过期，请重新登录');
  end if;

  if v_role = 'user' then
    return jsonb_build_object('ok', true, 'role', v_role, 'username', v_user,
      'perms', coalesce((select jsonb_build_object('practice', practice, 'daily', daily, 'quiz', quiz, 'wrong', wrong)
                          from public.app_perms where username = v_user),
                        '{"practice":true,"daily":true,"quiz":true,"wrong":true}'::jsonb),
      'state', (select jsonb_build_object('answers', answers, 'wrong', wrong, 'seen', seen, 'texts', texts)
                  from public.app_state where username = v_user));
  end if;

  return jsonb_build_object('ok', true, 'role', v_role, 'username', v_user, 'state', null);
end $$;

-- ------------------------------------------------------------
-- 接口 5：上传做题进度（子账号换设备可继续）
-- ------------------------------------------------------------
create or replace function public.app_sync(
  p_token text, p_answers jsonb, p_wrong jsonb, p_seen jsonb, p_texts jsonb)
returns jsonb language plpgsql security definer set search_path = public, extensions as $$
declare v_user text;
begin
  select username into v_user from public.app_tokens
    where token = p_token and expires_at > now() and role = 'user';
  if v_user is null then return jsonb_build_object('ok', false, 'msg', '登录已过期'); end if;

  insert into public.app_state(username, answers, wrong, seen, texts, updated_at)
  values (v_user, coalesce(p_answers, '{}'::jsonb), coalesce(p_wrong, '[]'::jsonb),
          coalesce(p_seen, '{}'::jsonb), coalesce(p_texts, '{}'::jsonb), now())
  on conflict (username) do update
    set answers = excluded.answers, wrong = excluded.wrong,
        seen = excluded.seen, texts = excluded.texts, updated_at = now();
  return jsonb_build_object('ok', true);
end $$;

-- ------------------------------------------------------------
-- 接口 6：批量上传答题流水（统计用）
-- ------------------------------------------------------------
create or replace function public.app_events(p_token text, p_items jsonb)
returns jsonb language plpgsql security definer set search_path = public, extensions as $$
declare v_user text;
begin
  select username into v_user from public.app_tokens
    where token = p_token and expires_at > now() and role = 'user';
  if v_user is null then return jsonb_build_object('ok', false, 'msg', '登录已过期'); end if;

  insert into public.app_events(username, qid, ok)
  select v_user, it.qid, it.ok
    from jsonb_to_recordset(coalesce(p_items, '[]'::jsonb)) as it(qid text, ok boolean)
   where coalesce(it.qid, '') <> '';
  return jsonb_build_object('ok', true, 'n', jsonb_array_length(coalesce(p_items, '[]'::jsonb)));
end $$;

-- ------------------------------------------------------------
-- 接口 7：总账号后台操作（账号 / 权限 / 下线 / 统计）
-- ------------------------------------------------------------
create or replace function public.app_admin(p_token text, p_op text, p_args jsonb default '{}'::jsonb)
returns jsonb language plpgsql security definer set search_path = public, extensions as $$
declare
  v_user text; v_role text; v_u text; v_p text; v_k text; v_on boolean;
  v_accounts jsonb; v_stats jsonb;
begin
  select username, role into v_user, v_role
    from public.app_tokens where token = p_token and expires_at > now();
  if v_user is null then return jsonb_build_object('ok', false, 'msg', '登录已过期，请重新登录'); end if;
  if v_role <> 'admin' then return jsonb_build_object('ok', false, 'msg', '只有总账号可以管理'); end if;

  p_args := coalesce(p_args, '{}'::jsonb);

  if p_op = 'overview' then
    select coalesce(jsonb_agg(jsonb_build_object(
             'u', a.username, 'enabled', a.enabled, 'last_login', a.last_login_at,
             'perms', jsonb_build_object(
               'practice', coalesce(pp.practice, true), 'daily', coalesce(pp.daily, true),
               'quiz', coalesce(pp.quiz, true), 'wrong', coalesce(pp.wrong, true))
           ) order by a.username), '[]'::jsonb)
      into v_accounts
      from public.app_accounts a
      left join public.app_perms pp on pp.username = a.username;

    select coalesce(jsonb_agg(t.x order by (t.x->>'last') desc nulls last), '[]'::jsonb)
      into v_stats
      from (
        select jsonb_build_object(
          'u', a.username,
          'total',  coalesce(e.total, 0),
          'acc',    coalesce(e.acc, 0),
          'wrong',  coalesce(jsonb_array_length(coalesce(s.wrong, '[]'::jsonb)), 0),
          'days7',  coalesce(e.days7, 0),
          'actdays',coalesce(e.actdays, 0),
          'last',   to_char(greatest(a.last_login_at, e.last), 'YYYY-MM-DD HH24:MI')
        ) as x
        from public.app_accounts a
        left join public.app_state s on s.username = a.username
        left join (
          select username,
                 count(*) as total,
                 round(100.0 * count(*) filter (where ok) / nullif(count(*), 0)) as acc,
                 count(*) filter (where ts > now() - interval '7 days') as days7,
                 count(distinct (ts at time zone 'Asia/Shanghai')::date) as actdays,
                 max(ts) as last
            from public.app_events group by username
        ) e on e.username = a.username
      ) t;
    return jsonb_build_object('ok', true, 'accounts', v_accounts, 'stats', v_stats);

  elsif p_op = 'add' then
    v_u := trim(coalesce(p_args->>'u', ''));
    v_p := coalesce(p_args->>'p', '');
    if v_u = '' or v_p = '' then return jsonb_build_object('ok', false, 'msg', '账号和密码不能为空'); end if;
    if length(v_p) < 6 then return jsonb_build_object('ok', false, 'msg', '密码至少 6 位'); end if;
    if exists (select 1 from public.app_accounts where username = v_u) then
      update public.app_accounts set pwd_hash = crypt(v_p, gen_salt('bf')) where username = v_u;
      delete from public.app_tokens where username = v_u;
      return jsonb_build_object('ok', true, 'msg', '已重置「' || v_u || '」的密码，原登录已失效');
    else
      insert into public.app_accounts(username, pwd_hash) values (v_u, crypt(v_p, gen_salt('bf')));
      insert into public.app_perms(username) values (v_u) on conflict do nothing;
      return jsonb_build_object('ok', true, 'msg', '已添加子账号「' || v_u || '」');
    end if;

  elsif p_op = 'del' then
    v_u := coalesce(p_args->>'u', '');
    delete from public.app_tokens where username = v_u;
    delete from public.app_events where username = v_u;
    delete from public.app_accounts where username = v_u;
    return jsonb_build_object('ok', true, 'msg', '已删除「' || v_u || '」（含进度与答题流水）');

  elsif p_op = 'enable' then
    v_u := coalesce(p_args->>'u', '');
    v_on := coalesce((p_args->>'on')::boolean, true);
    update public.app_accounts set enabled = v_on where username = v_u;
    if not v_on then delete from public.app_tokens where username = v_u; end if;
    return jsonb_build_object('ok', true, 'msg', case when v_on then '已恢复「' || v_u || '」登录' else '已停用「' || v_u || '」并踢下线' end);

  elsif p_op = 'perms' then
    v_u := coalesce(p_args->>'u', '');
    v_k := coalesce(p_args->>'k', '');
    v_on := coalesce((p_args->>'on')::boolean, true);
    if v_k not in ('practice', 'daily', 'quiz', 'wrong') then
      return jsonb_build_object('ok', false, 'msg', '未知权限项');
    end if;
    insert into public.app_perms(username) values (v_u) on conflict do nothing;
    if v_k = 'practice' then update public.app_perms set practice = v_on where username = v_u;
    elsif v_k = 'daily' then update public.app_perms set daily = v_on where username = v_u;
    elsif v_k = 'quiz'  then update public.app_perms set quiz  = v_on where username = v_u;
    else update public.app_perms set wrong = v_on where username = v_u;
    end if;
    return jsonb_build_object('ok', true, 'msg', '「' || v_u || '」的权限已保存（学生刷新页面生效）');

  elsif p_op = 'kick' then
    v_u := coalesce(p_args->>'u', '');
    delete from public.app_tokens where username = v_u;
    return jsonb_build_object('ok', true, 'msg', '已强制「' || v_u || '」下线');

  elsif p_op = 'adminpwd' then
    v_p := coalesce(p_args->>'p', '');
    if length(v_p) < 6 then return jsonb_build_object('ok', false, 'msg', '新密码至少 6 位'); end if;
    update public.app_admin set pwd_hash = crypt(v_p, gen_salt('bf')) where id = 1;
    delete from public.app_tokens where username = v_user and role = 'admin';
    return jsonb_build_object('ok', true, 'msg', '总账号密码已更新，请重新登录');

  else
    return jsonb_build_object('ok', false, 'msg', '未知操作：' || coalesce(p_op, ''));
  end if;
end $$;

grant execute on function
  public.app_ping(), public.app_init(text, text), public.app_login(text, text),
  public.app_me(text), public.app_sync(text, jsonb, jsonb, jsonb, jsonb),
  public.app_events(text, jsonb), public.app_admin(text, text, jsonb)
to anon, authenticated;
