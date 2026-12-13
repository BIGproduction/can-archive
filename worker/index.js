// Worker: каталог (/api/cans), регистрация и вход, публикация банок, фото из R2 (/img/...)
const BRANDS = ['Coca-Cola']; // остальные бренды убраны (были: Monster, Red Bull, Pepsi, Schweppes, Fanta)
const TYPES = { 'image/jpeg': 'jpg', 'image/png': 'png', 'image/webp': 'webp' };
const MAX_FILE = 8 * 1024 * 1024;
const enc = new TextEncoder();
const hex = b => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, '0')).join('');
const unhex = h => new Uint8Array(h.match(/../g).map(x => parseInt(x, 16)));
const json = (o, status = 200, headers = {}) => Response.json(o, { status, headers });
const isAdmin = u => !!u && (u.role === 'owner' || u.role === 'admin'); // админы могут всё, обычные пользователи только публикуют банки

async function pbkdf2(password, salt) {
  const key = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
  return hex(await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: 100000 }, key, 256));
}
const sha = async s => hex(await crypto.subtle.digest('SHA-256', enc.encode(s)));

function sid(request) {
  const m = (request.headers.get('Cookie') || '').match(/(?:^|; )sid=([0-9a-f]+)/);
  return m && m[1];
}
async function currentUser(request, env) {
  const t = sid(request);
  if (!t) return null;
  return env.DB.prepare('SELECT u.id, u.nick, u.role FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = ? AND s.expires > ?')
    .bind(await sha(t), Date.now()).first();
}
async function startSession(env, userId) {
  const t = hex(crypto.getRandomValues(new Uint8Array(32)));
  await env.DB.prepare('INSERT INTO sessions (token_hash, user_id, expires) VALUES (?, ?, ?)')
    .bind(await sha(t), userId, Date.now() + 30 * 864e5).run();
  return `sid=${t}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=2592000`;
}

async function register(request, env) {
  const { nick, password } = await request.json().catch(() => ({}));
  if (!/^[\p{L}\p{N}_-]{3,20}$/u.test(nick || '')) return json({ error: 'Nickname: 3–20 characters (letters, digits, _ and -)' }, 400);
  if (typeof password !== 'string' || password.length < 8 || password.length > 100) return json({ error: 'Password: at least 8 characters' }, 400);
  const salt = crypto.getRandomValues(new Uint8Array(16));
  try {
    const r = await env.DB.prepare('INSERT INTO users (nick, nick_lc, salt, hash, created) VALUES (?, ?, ?, ?, ?)')
      .bind(nick, nick.toLowerCase(), hex(salt), await pbkdf2(password, salt), Date.now()).run();
    return json({ nick, role: null }, 200, { 'Set-Cookie': await startSession(env, r.meta.last_row_id) });
  } catch (e) {
    if (/UNIQUE/i.test(String(e && e.message || e))) return json({ error: 'This nickname is already taken' }, 409);
    throw e;
  }
}

async function login(request, env) {
  const { nick, password } = await request.json().catch(() => ({}));
  const u = await env.DB.prepare('SELECT * FROM users WHERE nick_lc = ?').bind(String(nick || '').toLowerCase()).first();
  if (!u || (await pbkdf2(String(password || ''), unhex(u.salt))) !== u.hash) return json({ error: 'Wrong nickname or password' }, 401);
  return json({ nick: u.nick, role: u.role || null }, 200, { 'Set-Cookie': await startSession(env, u.id) });
}

async function logout(request, env) {
  const t = sid(request);
  if (t) await env.DB.prepare('DELETE FROM sessions WHERE token_hash = ?').bind(await sha(t)).run();
  return json({ ok: true }, 200, { 'Set-Cookie': 'sid=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0' });
}

async function cans(q, env, request) {
  const kind = q.get('kind');
  let u = null;
  if (kind) {
    if (!['owned', 'wish'].includes(kind)) return json({ error: 'Invalid data' }, 400);
    u = await currentUser(request, env);
    if (!u) return json(NEED_LOGIN, 401);
  }
  if (q.get('meta') && kind) {
    const c = await env.DB.prepare('SELECT c.brand AS brand, COUNT(*) AS n FROM cans c JOIN user_cans uc ON uc.can_id = c.id WHERE uc.user_id = ? AND uc.kind = ? GROUP BY c.brand').bind(u.id, kind).all();
    const cv = await env.DB.prepare('SELECT brand, k FROM (SELECT c.brand AS brand, COALESCE(c.cover, c.photo) AS k, ROW_NUMBER() OVER (PARTITION BY c.brand ORDER BY c.id DESC) rn FROM cans c JOIN user_cans uc ON uc.can_id = c.id WHERE uc.user_id = ? AND uc.kind = ? AND COALESCE(c.cover, c.photo) IS NOT NULL) WHERE rn <= 9').bind(u.id, kind).all();
    const have = new Set(c.results.map(r => r.brand)), covers = {};
    for (const r of cv.results) (covers[r.brand] ||= []).push(r.k);
    return json({ brands: BRANDS.filter(b => have.has(b)), covers });
  }
  if (q.get('meta') && q.get('brand')) {
    const b = q.get('brand');
    const col = async (c, order) => (await env.DB.prepare(`SELECT DISTINCT ${c} AS v FROM cans WHERE brand = ? AND ${c} IS NOT NULL ORDER BY ${order}`).bind(b).all()).results.map(r => r.v);
    return json({ countries: (await env.DB.prepare('SELECT MIN(j.value) AS v FROM cans c, json_each(c.countries) j WHERE c.brand = ? GROUP BY lower(j.value) ORDER BY 1').bind(b).all()).results.map(r => r.v), names: (await env.DB.prepare('SELECT MIN(name) AS v FROM cans WHERE brand = ? GROUP BY lower(name) ORDER BY 1').bind(b).all()).results.map(r => r.v), volumes: await col('volume', '1'), years: await col('year', '1 DESC'), features: (await env.DB.prepare('SELECT MIN(j.value) AS v FROM cans c, json_each(c.feature_list) j WHERE c.brand = ? GROUP BY lower(j.value) ORDER BY 1').bind(b).all()).results.map(r => r.v) });
  }
  if (q.get('meta')) {
    const c = await env.DB.prepare('SELECT brand, COUNT(*) n FROM cans GROUP BY brand').all();
    const countries = await env.DB.prepare('SELECT MIN(j.value) AS v FROM cans c, json_each(c.countries) j GROUP BY lower(j.value) ORDER BY 1').all();
    const n = await env.DB.prepare('SELECT COUNT(*) n FROM cans').first();
    const vols = await env.DB.prepare('SELECT DISTINCT volume v FROM cans WHERE volume IS NOT NULL ORDER BY 1').all();
    const yrs = await env.DB.prepare('SELECT DISTINCT year v FROM cans WHERE year IS NOT NULL ORDER BY 1 DESC').all();
    const cv = await env.DB.prepare('SELECT brand, k FROM (SELECT brand, COALESCE(cover, photo) AS k, ROW_NUMBER() OVER (PARTITION BY brand ORDER BY id DESC) rn FROM cans WHERE COALESCE(cover, photo) IS NOT NULL) WHERE rn <= 9').all();
    const covers = {};
    for (const r of cv.results) (covers[r.brand] ||= []).push(r.k);
    return json({
      brands: BRANDS,
      counts: Object.fromEntries(c.results.map(r => [r.brand, r.n])),
      countries: countries.results.map(r => r.v),
      volumes: vols.results.map(r => r.v),
      years: yrs.results.map(r => r.v),
      features: (await env.DB.prepare('SELECT MIN(j.value) AS v FROM cans c, json_each(c.feature_list) j GROUP BY lower(j.value) ORDER BY 1').all()).results.map(r => r.v),
      covers,
      all: n.n
    });
  }
  const where = [], args = [];
  if (q.get('brand')) { where.push('brand = ?'); args.push(q.get('brand')); }
  if (q.get('name')) { where.push('c.name = ? COLLATE NOCASE'); args.push(q.get('name')); }
  if (q.get('country')) { where.push('EXISTS (SELECT 1 FROM json_each(c.countries) j WHERE j.value = ? COLLATE NOCASE)'); args.push(q.get('country')); }
  if (q.get('features')) { where.push('EXISTS (SELECT 1 FROM json_each(c.feature_list) j WHERE j.value = ? COLLATE NOCASE)'); args.push(q.get('features')); }
  for (const k of ['volume', 'year', 'series_id']) if (q.get(k)) { where.push(`${k} = ?`); args.push(Number(q.get(k))); }
  if (q.get('q')) { where.push('(name LIKE ? OR description LIKE ?)'); args.push(`%${q.get('q')}%`, `%${q.get('q')}%`); }
  const w = where.length ? ' WHERE ' + where.join(' AND ') : '';
  const limit = Math.min(Number(q.get('limit')) || 48, 100), offset = Number(q.get('offset')) || 0;
  const join = kind ? ' JOIN user_cans uc ON uc.can_id = c.id AND uc.user_id = ? AND uc.kind = ?' : '';
  const jargs = kind ? [u.id, kind] : [];
  const order = q.get('series_id') ? 'c.sort IS NULL, c.sort, c.id DESC' : 'c.id DESC';
  const total = await env.DB.prepare('SELECT COUNT(*) n FROM cans c' + join + w).bind(...jargs, ...args).first();
  const rows = await env.DB.prepare('SELECT c.*, u.nick AS author FROM cans c LEFT JOIN users u ON u.id = c.user_id' + join + w + ' ORDER BY ' + order + ' LIMIT ? OFFSET ?')
    .bind(...jargs, ...args, limit, offset).all();
  return json({ total: total.n, items: rows.results });
}

// несколько Features на банку: поля features повторяются, максимум 20, можно ни одного
function parseFeatures(f) {
  const list = [], seen = new Set();
  for (const v of f.getAll('features')) {
    const c = String(v || '').trim();
    if (!c) continue;
    if (c.length > 60) return null;
    if (!seen.has(c.toLowerCase())) { seen.add(c.toLowerCase()); list.push(c); }
  }
  return list.length <= 20 ? list : null;
}

// несколько стран на банку: поля country повторяются, максимум 20
function parseCountries(f) {
  const list = [], seen = new Set();
  for (const v of f.getAll('country')) {
    const c = String(v || '').trim();
    if (!c) continue;
    if (c.length > 60) return null;
    if (!seen.has(c.toLowerCase())) { seen.add(c.toLowerCase()); list.push(c); }
  }
  return list.length && list.length <= 20 ? list : null;
}

async function publish(request, env) {
  const user = await currentUser(request, env);
  if (!user) return json({ error: 'Please log in or sign up first' }, 401);
  if (!env.PHOTOS) return json({ error: 'Photo storage is not connected' }, 501);

  const f = await request.formData().catch(() => null);
  if (!f) return json({ error: 'Invalid data' }, 400);
  const brand = f.get('brand'), featureList = parseFeatures(f);
  const name = String(f.get('name') || '').trim(), countries = parseCountries(f);
  const description = String(f.get('description') || '').trim();
  const volume = Number(f.get('volume')), year = Number(f.get('year'));
  const photo = f.get('photo'), cover = f.get('cover');
  const seriesId = Number(f.get('series_id'));

  if (!BRANDS.includes(brand)) return json({ error: 'Select a brand' }, 400);
  const ser = await env.DB.prepare('SELECT id FROM series WHERE id = ? AND brand = ?').bind(seriesId, brand).first();
  if (!ser) return json({ error: 'Select a flavor/series folder' }, 400);
  if (!name || name.length > 120) return json({ error: 'Enter a name (up to 120 characters)' }, 400);
  if (!countries) return json({ error: 'Enter 1 to 20 countries (up to 60 characters each)' }, 400);
  if (!Number.isInteger(volume) || volume < 1 || volume > 5000) return json({ error: 'Volume: a number from 1 to 5000 ml' }, 400);
  if (!Number.isInteger(year) || year < 1900 || year > 2100) return json({ error: 'Enter a year' }, 400);
  if (!featureList) return json({ error: 'Features: up to 20, each up to 60 characters' }, 400);
  if (description.length > 2000) return json({ error: 'Description is too long' }, 400);

  const okFile = x => x && typeof x === 'object' && TYPES[x.type] && x.size > 0 && x.size <= MAX_FILE;
  // дублирование: если новое фото не выбрано, берём копию фото исходной банки
  let src = null;
  if (!okFile(photo)) {
    const copyFrom = Number(f.get('copy_from')) || 0;
    src = copyFrom ? await env.DB.prepare('SELECT photo, cover FROM cans WHERE id = ?').bind(copyFrom).first() : null;
    if (!src || !src.photo) return json({ error: 'Photo: JPG, PNG or WebP, up to 8 MB' }, 400);
  }
  if (cover && cover.size && !okFile(cover)) return json({ error: 'Cover: JPG, PNG or WebP, up to 8 MB' }, 400);

  // новая банка встаёт в самый верх папки (раньше всех, у кого задан ручной порядок)
  const r = await env.DB.prepare('INSERT INTO cans (name, brand, country, countries, volume, year, features, feature_list, description, user_id, series_id, sort) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, (SELECT MIN(sort) - 1 FROM cans WHERE series_id = ?))')
    .bind(name, brand, countries.join(', '), JSON.stringify(countries), volume, year, featureList.join(', ') || null, featureList.length ? JSON.stringify(featureList) : null, description, user.id, seriesId, seriesId).run();
  const id = r.meta.last_row_id;
  try {
    let photoKey, coverKey;
    if (src) {
      photoKey = `cans/${id}.${src.photo.split('.').pop()}`;
      const po = await env.PHOTOS.get(src.photo);
      if (!po) throw new Error('source photo missing');
      await env.PHOTOS.put(photoKey, po.body, { httpMetadata: po.httpMetadata });
    } else {
      photoKey = `cans/${id}.${TYPES[photo.type]}`;
      await env.PHOTOS.put(photoKey, photo.stream(), { httpMetadata: { contentType: photo.type } });
    }
    coverKey = photoKey; // без отдельной обложки в каталоге показывается само фото
    if (cover && cover.size) {
      coverKey = `cans/${id}-cover.${TYPES[cover.type]}`;
      await env.PHOTOS.put(coverKey, cover.stream(), { httpMetadata: { contentType: cover.type } });
    } else if (src && src.cover && src.cover !== src.photo) {
      const co = await env.PHOTOS.get(src.cover);
      if (co) {
        coverKey = `cans/${id}-cover.${src.cover.split('.').pop()}`;
        await env.PHOTOS.put(coverKey, co.body, { httpMetadata: co.httpMetadata });
      }
    }
    await env.DB.prepare('UPDATE cans SET photo = ?, cover = ? WHERE id = ?').bind(photoKey, coverKey, id).run();
  } catch {
    await env.DB.prepare('DELETE FROM cans WHERE id = ?').bind(id).run();
    return json({ error: 'Could not save the photo, please try again' }, 500);
  }
  return json({ id });
}

async function seriesList(q, env, request) {
  if (q.get('id')) {
    const s = await env.DB.prepare('SELECT id, brand, name, parent_id, icon FROM series WHERE id = ?').bind(Number(q.get('id'))).first();
    if (!s) return json({ error: 'Folder not found' }, 404);
    const path = [s.name];
    let pid = s.parent_id;
    for (let i = 0; pid && i < 10; i++) {
      const a = await env.DB.prepare('SELECT name, parent_id FROM series WHERE id = ?').bind(pid).first();
      if (!a) break;
      path.unshift(a.name); pid = a.parent_id;
    }
    return json({ ...s, path });
  }
  const brand = q.get('brand') || '';
  if (q.get('all')) { // все папки бренда: для выбора папки при публикации и создании
    const all = await env.DB.prepare('SELECT id, name, parent_id, sort AS pos FROM series WHERE brand = ? ORDER BY sort IS NULL, sort, name').bind(brand).all();
    return json({ items: all.results });
  }
  const parent = q.get('parent') ? Number(q.get('parent')) : null;
  const kind = q.get('kind');
  if (kind) {
    if (!['owned', 'wish'].includes(kind)) return json({ error: 'Invalid data' }, 400);
    const u = await currentUser(request, env);
    if (!u) return json(NEED_LOGIN, 401);
    const mine = await env.DB.prepare(`WITH RECURSIVE sub(root, id) AS (
        SELECT id, id FROM series WHERE brand = ? AND parent_id IS ?
        UNION ALL SELECT sub.root, s.id FROM series s JOIN sub ON s.parent_id = sub.id)
      SELECT s.id, s.name, s.sort AS pos, s.icon FROM series s
      WHERE s.id IN (SELECT root FROM sub WHERE EXISTS (SELECT 1 FROM cans c JOIN user_cans uc ON uc.can_id = c.id WHERE c.series_id = sub.id AND uc.user_id = ? AND uc.kind = ?))
      ORDER BY s.sort IS NULL, s.sort, s.name`).bind(brand, parent, u.id, kind).all();
    return json({ items: mine.results });
  }
  const rows = await env.DB.prepare('SELECT id, name, sort AS pos, icon FROM series WHERE brand = ? AND parent_id IS ? ORDER BY sort IS NULL, sort, name').bind(brand, parent).all();
  return json({ items: rows.results });
}

async function orderSet(request, env) {
  const u = await currentUser(request, env);
  if (!u) return json(NEED_LOGIN, 401);
  if (!isAdmin(u)) return json({ error: 'Only admins can change the order' }, 403);
  const { kind, brand, series_id, ids } = await request.json().catch(() => ({}));
  if (!Array.isArray(ids) || ids.length > 2000 || !ids.every(Number.isInteger)) return json({ error: 'Invalid data' }, 400);
  let sql, extra;
  if (kind === 'series' && BRANDS.includes(brand)) { sql = 'UPDATE series SET sort = ? WHERE id = ? AND brand = ?'; extra = brand; }
  else if (kind === 'cans' && Number.isInteger(series_id)) { sql = 'UPDATE cans SET sort = ? WHERE id = ? AND series_id = ?'; extra = series_id; }
  else return json({ error: 'Invalid data' }, 400);
  const stmts = ids.map((id, i) => env.DB.prepare(sql).bind(i, id, extra));
  for (let i = 0; i < stmts.length; i += 100) await env.DB.batch(stmts.slice(i, i + 100));
  return json({ ok: true });
}

async function seriesCreate(request, env) {
  const user = await currentUser(request, env);
  if (!user) return json({ error: 'Please log in or sign up first' }, 401);
  if (!isAdmin(user)) return json({ error: 'Only admins can create folders' }, 403);
  const { brand, name, parent_id } = await request.json().catch(() => ({}));
  const n = String(name || '').trim();
  if (!BRANDS.includes(brand)) return json({ error: 'Select a brand' }, 400);
  if (!n || n.length > 60) return json({ error: 'Folder name: 1 to 60 characters' }, 400);
  let parent = null;
  if (parent_id) {
    const par = await env.DB.prepare('SELECT id FROM series WHERE id = ? AND brand = ?').bind(Number(parent_id), brand).first();
    if (!par) return json({ error: 'Parent folder not found' }, 400);
    parent = par.id;
  }
  try {
    const r = await env.DB.prepare('INSERT INTO series (brand, name, name_lc, user_id, created, parent_id) VALUES (?, ?, ?, ?, ?, ?)')
      .bind(brand, n, n.toLowerCase(), user.id, Date.now(), parent).run();
    return json({ id: r.meta.last_row_id });
  } catch (e) {
    if (/UNIQUE/i.test(String(e && e.message || e))) return json({ error: 'This folder already exists in this brand' }, 409);
    throw e;
  }
}

const NEED_LOGIN = { error: 'Please log in or sign up first' };

async function profileGet(request, env) {
  const u = await currentUser(request, env);
  if (!u) return json(NEED_LOGIN, 401);
  const row = await env.DB.prepare('SELECT avatar, start_year, countries FROM users WHERE id = ?').bind(u.id).first();
  const owned = await env.DB.prepare("SELECT COUNT(*) n FROM user_cans WHERE user_id = ? AND kind = 'owned'").bind(u.id).first();
  const brands = await env.DB.prepare("SELECT c.brand AS brand, COUNT(*) AS n FROM user_cans uc JOIN cans c ON c.id = uc.can_id WHERE uc.user_id = ? AND uc.kind = 'owned' GROUP BY c.brand ORDER BY n DESC, c.brand").bind(u.id).all();
  let countries = [];
  try { countries = JSON.parse(row.countries || '[]'); } catch {}
  return json({ nick: u.nick, avatar: row.avatar, start_year: row.start_year, countries, owned: owned.n, brands: brands.results });
}

async function profileSave(request, env) {
  const u = await currentUser(request, env);
  if (!u) return json(NEED_LOGIN, 401);
  const b = await request.json().catch(() => ({}));
  if ('start_year' in b) {
    const y = b.start_year === null || b.start_year === '' ? null : Number(b.start_year);
    if (y !== null && (!Number.isInteger(y) || y < 1900 || y > 2100)) return json({ error: 'Year: a number from 1900 to 2100' }, 400);
    await env.DB.prepare('UPDATE users SET start_year = ? WHERE id = ?').bind(y, u.id).run();
  }
  if ('countries' in b) {
    const c = b.countries;
    if (!Array.isArray(c) || c.length > 300 || !c.every(x => typeof x === 'string' && /^[\p{L}\p{N} :.'()-]{1,40}$/u.test(x))) return json({ error: 'Invalid country list' }, 400);
    await env.DB.prepare('UPDATE users SET countries = ? WHERE id = ?').bind(JSON.stringify([...new Set(c)]), u.id).run();
  }
  return json({ ok: true });
}

async function avatarSet(request, env) {
  const u = await currentUser(request, env);
  if (!u) return json(NEED_LOGIN, 401);
  if (!env.PHOTOS) return json({ error: 'Photo storage is not connected' }, 501);
  const f = await request.formData().catch(() => null);
  const file = f && f.get('file');
  if (!file || typeof file !== 'object' || !TYPES[file.type] || !file.size || file.size > 5 * 1024 * 1024) return json({ error: 'Photo: JPG, PNG or WebP, up to 5 MB' }, 400);
  const key = `avatars/${u.id}-${Date.now()}.${TYPES[file.type]}`;
  await env.PHOTOS.put(key, file.stream(), { httpMetadata: { contentType: file.type } });
  const old = await env.DB.prepare('SELECT avatar FROM users WHERE id = ?').bind(u.id).first();
  await env.DB.prepare('UPDATE users SET avatar = ? WHERE id = ?').bind(key, u.id).run();
  if (old && old.avatar) await env.PHOTOS.delete(old.avatar);
  return json({ avatar: key });
}

async function avatarDelete(request, env) {
  const u = await currentUser(request, env);
  if (!u) return json(NEED_LOGIN, 401);
  const old = await env.DB.prepare('SELECT avatar FROM users WHERE id = ?').bind(u.id).first();
  await env.DB.prepare('UPDATE users SET avatar = NULL WHERE id = ?').bind(u.id).run();
  if (old && old.avatar && env.PHOTOS) await env.PHOTOS.delete(old.avatar);
  return json({ ok: true });
}

async function collectionGet(request, env) {
  const u = await currentUser(request, env);
  if (!u) return json(NEED_LOGIN, 401);
  const rows = await env.DB.prepare('SELECT can_id, kind FROM user_cans WHERE user_id = ?').bind(u.id).all();
  return json({
    owned: rows.results.filter(r => r.kind === 'owned').map(r => r.can_id),
    wish: rows.results.filter(r => r.kind === 'wish').map(r => r.can_id)
  });
}

async function collectionSet(request, env) {
  const u = await currentUser(request, env);
  if (!u) return json(NEED_LOGIN, 401);
  const { id, kind, on } = await request.json().catch(() => ({}));
  if (!['owned', 'wish'].includes(kind) || !Number.isInteger(id)) return json({ error: 'Invalid data' }, 400);
  if (on) {
    const can = await env.DB.prepare('SELECT id FROM cans WHERE id = ?').bind(id).first();
    if (!can) return json({ error: 'Can not found' }, 404);
    await env.DB.prepare('INSERT OR IGNORE INTO user_cans (user_id, can_id, kind) VALUES (?, ?, ?)').bind(u.id, id, kind).run();
  } else {
    await env.DB.prepare('DELETE FROM user_cans WHERE user_id = ? AND can_id = ? AND kind = ?').bind(u.id, id, kind).run();
  }
  return json({ ok: true });
}

async function editCan(request, env) {
  const user = await currentUser(request, env);
  if (!user) return json(NEED_LOGIN, 401);
  if (!isAdmin(user)) return json({ error: 'Only admins can edit cans' }, 403);
  if (!env.PHOTOS) return json({ error: 'Photo storage is not connected' }, 501);
  const f = await request.formData().catch(() => null);
  if (!f) return json({ error: 'Invalid data' }, 400);
  const id = Number(f.get('id'));
  const old = Number.isInteger(id) ? await env.DB.prepare('SELECT * FROM cans WHERE id = ?').bind(id).first() : null;
  if (!old) return json({ error: 'Can not found' }, 404);

  const brand = f.get('brand'), featureList = parseFeatures(f);
  const name = String(f.get('name') || '').trim(), countries = parseCountries(f);
  const description = String(f.get('description') || '').trim();
  const volume = Number(f.get('volume')), year = Number(f.get('year')), seriesId = Number(f.get('series_id'));
  const photo = f.get('photo'), cover = f.get('cover');
  const newPhoto = !!photo && typeof photo === 'object' && photo.size > 0;
  const newCover = !!cover && typeof cover === 'object' && cover.size > 0;

  if (!BRANDS.includes(brand)) return json({ error: 'Select a brand' }, 400);
  const ser = await env.DB.prepare('SELECT id FROM series WHERE id = ? AND brand = ?').bind(seriesId, brand).first();
  if (!ser) return json({ error: 'Select a flavor/series folder' }, 400);
  if (!name || name.length > 120) return json({ error: 'Enter a name (up to 120 characters)' }, 400);
  if (!countries) return json({ error: 'Enter 1 to 20 countries (up to 60 characters each)' }, 400);
  if (!Number.isInteger(volume) || volume < 1 || volume > 5000) return json({ error: 'Volume: a number from 1 to 5000 ml' }, 400);
  if (!Number.isInteger(year) || year < 1900 || year > 2100) return json({ error: 'Enter a year' }, 400);
  if (!featureList) return json({ error: 'Features: up to 20, each up to 60 characters' }, 400);
  if (description.length > 2000) return json({ error: 'Description is too long' }, 400);
  const okFile = x => TYPES[x.type] && x.size <= MAX_FILE;
  if (newPhoto && !okFile(photo)) return json({ error: 'Photo: JPG, PNG or WebP, up to 8 MB' }, 400);
  if (newCover && !okFile(cover)) return json({ error: 'Cover: JPG, PNG or WebP, up to 8 MB' }, 400);

  // новые ключи с отметкой времени: старые адреса кэшируются браузером на год
  const stamp = Date.now();
  const photoKey = newPhoto ? `cans/${id}-${stamp}.${TYPES[photo.type]}` : old.photo;
  let coverKey = old.cover;
  if (newCover) coverKey = `cans/${id}-cover-${stamp}.${TYPES[cover.type]}`;
  else if (newPhoto && old.cover === old.photo) coverKey = photoKey;
  try {
    if (newPhoto) await env.PHOTOS.put(photoKey, photo.stream(), { httpMetadata: { contentType: photo.type } });
    if (newCover) await env.PHOTOS.put(coverKey, cover.stream(), { httpMetadata: { contentType: cover.type } });
  } catch {
    return json({ error: 'Could not save the photo, please try again' }, 500);
  }
  await env.DB.prepare('UPDATE cans SET name = ?, brand = ?, country = ?, countries = ?, volume = ?, year = ?, features = ?, feature_list = ?, description = ?, series_id = ?, photo = ?, cover = ?, sort = ? WHERE id = ?')
    .bind(name, brand, countries.join(', '), JSON.stringify(countries), volume, year, featureList.join(', ') || null, featureList.length ? JSON.stringify(featureList) : null, description, seriesId, photoKey, coverKey, old.series_id === seriesId ? old.sort : null, id).run();
  for (const k of new Set([old.photo, old.cover])) if (k && k !== photoKey && k !== coverKey) await env.PHOTOS.delete(k);
  return json({ ok: true });
}

// переименование папки и иконка папки (только админы)
async function seriesEdit(request, env) {
  const u = await currentUser(request, env);
  if (!u) return json(NEED_LOGIN, 401);
  if (!isAdmin(u)) return json({ error: 'Only admins can edit folders' }, 403);
  if (!env.PHOTOS) return json({ error: 'Photo storage is not connected' }, 501);
  const f = await request.formData().catch(() => null);
  if (!f) return json({ error: 'Invalid data' }, 400);
  const id = Number(f.get('id'));
  const old = Number.isInteger(id) ? await env.DB.prepare('SELECT * FROM series WHERE id = ?').bind(id).first() : null;
  if (!old) return json({ error: 'Folder not found' }, 404);
  const name = String(f.get('name') || '').trim();
  if (!name || name.length > 60) return json({ error: 'Folder name: 1 to 60 characters' }, 400);
  const icon = f.get('icon');
  const newIcon = !!icon && typeof icon === 'object' && icon.size > 0;
  if (newIcon && !(TYPES[icon.type] && icon.size <= MAX_FILE)) return json({ error: 'Icon: JPG, PNG or WebP, up to 8 MB' }, 400);
  let iconKey = old.icon;
  if (newIcon) iconKey = `series/${id}-${Date.now()}.${TYPES[icon.type]}`; // новый адрес: старые кэшируются браузером на год
  else if (f.get('remove_icon') === '1') iconKey = null;
  try {
    if (newIcon) await env.PHOTOS.put(iconKey, icon.stream(), { httpMetadata: { contentType: icon.type } });
    await env.DB.prepare('UPDATE series SET name = ?, name_lc = ?, icon = ? WHERE id = ?').bind(name, name.toLowerCase(), iconKey, id).run();
  } catch (e) {
    if (newIcon) await env.PHOTOS.delete(iconKey);
    if (/UNIQUE/i.test(String(e && e.message || e))) return json({ error: 'This folder already exists in this brand' }, 409);
    throw e;
  }
  if (old.icon && old.icon !== iconKey) await env.PHOTOS.delete(old.icon);
  return json({ ok: true });
}

// ОДНОРАЗОВАЯ очистка: удаляет банки, папки и файлы всех брендов, кроме указанного. Только владелец.
// По умолчанию только считает (dry); для удаления нужны dry:false и confirm:'DELETE'.
async function purgeOtherBrands(request, env) {
  const u = await currentUser(request, env);
  if (!u) return json(NEED_LOGIN, 401);
  if (u.role !== 'owner') return json({ error: 'Only the owner can do this' }, 403);
  if (!env.PHOTOS) return json({ error: 'Photo storage is not connected' }, 501);
  const { keep, dry, confirm } = await request.json().catch(() => ({}));
  if (!BRANDS.includes(keep)) return json({ error: 'Unknown brand to keep' }, 400);
  const gone = await env.DB.prepare('SELECT id, photo, cover FROM cans WHERE brand <> ?').bind(keep).all();
  const goneSeries = await env.DB.prepare('SELECT id, icon FROM series WHERE brand <> ?').bind(keep).all();
  const kept = await env.DB.prepare('SELECT photo, cover FROM cans WHERE brand = ?').bind(keep).all();
  const keptSeries = await env.DB.prepare('SELECT icon FROM series WHERE brand = ?').bind(keep).all();
  const protectedKeys = new Set([...kept.results.flatMap(c => [c.photo, c.cover]), ...keptSeries.results.map(x => x.icon)].filter(Boolean));
  const keys = new Set();
  for (const c of gone.results) for (const k of [c.photo, c.cover]) if (k && !protectedKeys.has(k)) keys.add(k);
  for (const x of goneSeries.results) if (x.icon && !protectedKeys.has(x.icon)) keys.add(x.icon);
  const report = { cans: gone.results.length, series: goneSeries.results.length, files: keys.size, kept_cans: kept.results.length };
  if (dry !== false) return json({ dry: true, ...report });
  if (confirm !== 'DELETE') return json({ error: 'Type DELETE to confirm' }, 400);
  const all = [...keys];
  for (let i = 0; i < all.length; i += 500) await env.PHOTOS.delete(all.slice(i, i + 500));
  await env.DB.prepare('DELETE FROM user_cans WHERE can_id IN (SELECT id FROM cans WHERE brand <> ?)').bind(keep).run();
  await env.DB.prepare('DELETE FROM cans WHERE brand <> ?').bind(keep).run();
  await env.DB.prepare('DELETE FROM series WHERE brand <> ?').bind(keep).run();
  return json({ dry: false, ...report });
}

async function image(env, key) {
  if (!key || key.includes('..')) return new Response('Bad request', { status: 400 });
  const o = await env.PHOTOS.get(key);
  if (!o) return new Response('Not found', { status: 404 });
  return new Response(o.body, { headers: { 'Content-Type': o.httpMetadata?.contentType || 'image/jpeg', 'Cache-Control': 'public, max-age=31536000, immutable' } });
}

async function handle(request, env) {
    const url = new URL(request.url), p = url.pathname, m = request.method;
    if (m !== 'GET' && m !== 'HEAD') {
      const o = request.headers.get('Origin');
      if (o && o !== url.origin) return json({ error: 'Forbidden' }, 403);
    }
    if (p === '/api/cans') return m === 'POST' ? publish(request, env) : cans(url.searchParams, env, request);
    if (p === '/api/profile') return m === 'POST' ? profileSave(request, env) : profileGet(request, env);
    if (p === '/api/avatar') return m === 'POST' ? avatarSet(request, env) : m === 'DELETE' ? avatarDelete(request, env) : json({ error: 'Method not allowed' }, 405);
    if (p === '/api/collection') return m === 'POST' ? collectionSet(request, env) : collectionGet(request, env);
    if (p === '/api/can-edit' && m === 'POST') return editCan(request, env);
    if (p === '/api/series-edit' && m === 'POST') return seriesEdit(request, env);
    if (p === '/api/purge-other-brands' && m === 'POST') return purgeOtherBrands(request, env);
    if (p === '/api/series') return m === 'POST' ? seriesCreate(request, env) : seriesList(url.searchParams, env, request);
    if (p === '/api/order' && m === 'POST') return orderSet(request, env);
    if (p === '/api/me') { const u = await currentUser(request, env); return json({ nick: u ? u.nick : null, role: u ? u.role || null : null }); }
    if (p === '/api/register' && m === 'POST') return register(request, env);
    if (p === '/api/login' && m === 'POST') return login(request, env);
    if (p === '/api/logout' && m === 'POST') return logout(request, env);
    if (p.startsWith('/img/')) return image(env, decodeURIComponent(p.slice(5)));
    return env.ASSETS.fetch(request);
}

export default {
  async fetch(request, env) {
    try { return await handle(request, env); }
    catch (e) { return json({ error: 'Server error: ' + (e && e.message || e) }, 500); }
  }
};
