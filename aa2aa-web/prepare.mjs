// Local preview only. The caller must obtain the user's choice of a dedicated,
// local, trusted directory. No recursive walk, writes, network or authorizations.
// One project per immediate subdirectory. See fixtures/examples.json for format.
// Ignore all fields except the three labels and the marked plain-text section.
// File flags are filters, never evidence of consent to send. Review is mandatory.

import {constants as fs} from 'node:fs';
import {lstat, open, opendir, realpath} from 'node:fs/promises';
import {fileURLToPath} from 'node:url';
import {homedir} from 'node:os';
import path from 'node:path';

const MAX_FILE = 65536;
const DAY = 86400000;
const fail = () => { throw new Error('请选用一个可读取、安全且范围更小的本地项目目录。'); };
const key = value => value.normalize('NFKC').toLowerCase().replace(/\s/g, '');
const plain = /^[A-Za-z0-9\u3400-\u4dbf\u4e00-\u9fff \n.,:;!?'"%+()，。：、；！？‘’“”（）《》【】·—…￥％＋-]+$/u;
const privateFields = new Set(['收件人','投资机构','投资人','联系方式','访谈时间','访谈地点','内部评价']);
const required = new Set(['项目','分类','重点','获准转发','已脱敏']);
const restricted = /不得(?:转发|披露|外传)|禁止(?:转发|外传|分享)|仅(?:限|供)内部|保密|未经授权|未获授权|机密|内部资料|严禁外传|请勿(?:外传|转发|分享)|不(?:可|能|允许)(?:外传|转发|分享)|confidential|donotshare/;
const sensitive = /(?:[0-9][ ().+\-]*){7}|联系(?:人|我|电话|方式|邮箱|地址)|手机(?:号|电话)|电话|传真|微信|邮箱|邮件地址|住址|见面地点|会面地点|收件人|访谈(?:地点|时间)|内部评价|内部意见|投资人|投资机构|身份证|银行卡|密码|验证码|口令|私钥|wechat|weixin|whatsapp|telegram|e-?mail|qq|(?:vx|wx|tel|phone|mobile)[:0-9]|www[.。]|[.][a-z\u3400-\u9fff]|[a-z0-9]。(?:com|cn|org|net|io|ai)(?![a-z])|(?:[0-9]{1,3}[.]){3}[0-9]{1,3}|localhost|(?:https?|mailto|data|file|tel|sms|javascript|vbscript|ftp):|url\(|%pdf|jvber|-----begin|\(at\)|\(dot\)/u;

// Attachment classification is filename-only. Neither contents nor filenames
// are returned to the browser, including for genuine marketing documents.
export function classifyFilename(name) {
  const n = name.normalize('NFKC').toLowerCase();
  if (/(?:纪要|(?:^|[^a-z])minutes(?=[^a-z]|$)).*\.md$/u.test(n)) return 'minutes';
  if (!/\.(?:pdf|pptx?|key)$/u.test(n)) return null;
  if (/teaser|项目简介|项目简报|一页纸/u.test(n)) return 'teaser';
  if (/商业计划|商业企划|business[ _-]*plan|pitch[ _-]*deck|(?:^|[^a-z])bp(?:[^a-z]|$)/u.test(n)) return 'bp';
  return null;
}

function parse(project, text) {
  const raw = text.replace(/^\uFEFF/u,'').replaceAll('\r\n','\n');
  if (/[\r\0]|^ *(?:```|~~~)|<!--/mu.test(raw) || restricted.test(key(raw))) return null;
  const lines = raw.split('\n');
  const boundary = lines.indexOf('---', 1);
  if (lines[0] !== '---' || boundary < 6 || boundary > 13 || lines.includes('---',boundary+1)) return null;
  const fields = new Map();
  for (const line of lines.slice(1,boundary)) {
    const m = /^([^:：\s]+)[:：] *(.+)$/u.exec(line);
    if (!m || fields.has(m[1]) || !(required.has(m[1]) || privateFields.has(m[1]))) return null;
    fields.set(m[1],m[2].trim());
  }
  if ([...required].some(k=>!fields.get(k)) || fields.get('获准转发') !== '是' ||
      fields.get('已脱敏') !== '是' || !['是','否'].includes(fields.get('重点'))) return null;

  let section = '', marked = false;
  const share = [];
  for (const line of lines.slice(boundary+1)) {
    if (line.startsWith('## ')) {
      section = line.slice(3).trim();
      if (section === '脱敏纪要') {
        if (marked) return null;
        marked = true;
      } else if (!privateFields.has(section)) return null;
    } else if (section === '脱敏纪要') share.push(line);
    else if (!section && line.trim()) return null;
  }
  const title = fields.get('项目'), tag = fields.get('分类'), markdown = share.join('\n').trim();
  if (!marked || key(title)!==key(project) || title.length>40 || tag.length>20 ||
      Buffer.byteLength(markdown)>8192 || ![title,tag,markdown].every(v=>plain.test(v)) ||
      sensitive.test(key(title+tag+markdown))) return null;
  return {title, tag, markdown, important:fields.get('重点')==='是'};
}

function monthStart(now) {
  const d = new Date(now);
  if (!Number.isSafeInteger(now) || !Number.isFinite(+d)) fail();
  const date = d.getDate();
  d.setDate(0);
  d.setDate(Math.min(date,d.getDate()));
  return +d;
}

// Most recent minutes govern a project. A newer unapproved record cannot
// resurrect an older draft. Tied, contradictory versions are withheld.
// Duplicates never downgrade the explicit priority of an earlier record.
function collect(records, now) {
  const since = monthStart(now), projects = new Map(), bodies = new Map();
  for (const record of records) {
    const {project, name, mtime, text} = record;
    if (mtime < since || classifyFilename(name)!=='minutes') continue;
    const id = key(project), prior = projects.get(id);
    const draft = mtime <= now && text!==null ? parse(project,text) : null;
    const important = !!(draft?.important || prior?.important);
    if (!prior || mtime > prior.mtime) projects.set(id,{mtime,draft,important});
    else {
      prior.important = important;
      if (mtime === prior.mtime && (!draft || !prior.draft || prior.draft.markdown!==draft.markdown ||
          prior.draft.tag!==draft.tag)) prior.draft = null;
    }
  }
  for (const {draft,important} of projects.values()) {
    if (!draft) continue;
    const id = key(draft.markdown), prior = bodies.get(id);
    if (prior) prior.important ||= important;
    else bodies.set(id,{...draft,important});
  }
  if (bodies.size > 50) throw new Error('可预览项目超过 50 个，请分批选择更小的目录。');
  return [...bodies.values()];
}

function validRoot(root) {
  if (typeof root!=='string' || !path.isAbsolute(root) || /^[/\\]{2}/.test(root) ||
      /[\x00-\x1F]|(?:^|[/\\])\.{1,2}(?:[/\\]|$)/.test(root)) fail();
  if (process.platform==='win32' && (!/^[a-z]:[/\\]/i.test(root) ||
      /[:]|[. ](?:[/\\]|$)/.test(root.slice(2)))) fail();
  const dir = path.resolve(root), home = path.resolve(homedir());
  // Darwin and Windows may expose the same home with different case or
  // Unicode normalization. Refuse aliases before opening any directory.
  const fold = s => s.normalize('NFC').toLowerCase();
  const rel = path.relative(fold(dir),fold(home));
  if (dir===path.parse(dir).root || rel==='' || !(rel==='..' || rel.startsWith('..'+path.sep) ||
      path.isAbsolute(rel))) fail();
  if (path.relative(path.parse(dir).root,dir).split(path.sep).length<2) fail();
  return dir;
}

const same = (a,b) => a.dev===b.dev && a.ino===b.ino && a.mtimeNs===b.mtimeNs && a.ctimeNs===b.ctimeNs;
const stat = p => lstat(p,{bigint:true});
async function safeDirectory(dir) {
  const s = await stat(dir);
  if (!s.isDirectory() || s.isSymbolicLink() || path.relative(dir,await realpath(dir))!=='') fail();
  return s;
}

async function names(dir, budget) {
  const out=[];
  for await (const entry of await opendir(dir)) {
    if (--budget.entries < 0) fail();
    if (entry.name.startsWith('.') || entry.isSymbolicLink()) continue;
    out.push(entry.name);
  }
  return out.sort();
}

async function load(file, before) {
  if (!before.isFile() || before.nlink!==1n || before.size>MAX_FILE) return null;
  const handle = await open(file,fs.O_RDONLY | (fs.O_NOFOLLOW||0) | (fs.O_NONBLOCK||0));
  try {
    const opened = await handle.stat({bigint:true});
    if (!opened.isFile() || !same(before,opened) || opened.nlink!==1n) fail();
    const buf = Buffer.alloc(Number(before.size)+1);
    const {bytesRead} = await handle.read(buf,0,buf.length,0);
    if (bytesRead!==Number(before.size) || !same(before,await handle.stat({bigint:true})) ||
        !same(before,await stat(file))) fail();
    try { return new TextDecoder('utf-8',{fatal:true}).decode(buf.subarray(0,bytesRead)); }
    catch { return null; }
  } finally { await handle.close(); }
}

export async function prepare(root, now=Date.now()) {
  const records=[];
  try {
    const dir = validRoot(root), base = await safeDirectory(dir), since = monthStart(now);
    const budget={entries:8192};
    for (const project of await names(dir,budget)) {
      const folder=path.join(dir,project);
      if (!(await stat(folder)).isDirectory()) continue;
      const parent = await safeDirectory(folder);
      if (base.dev!==parent.dev) fail();
      for (const name of await names(folder,budget)) {
        if (classifyFilename(name)!=='minutes') continue;
        const file = path.join(folder,name), info = await stat(file);
        const mtime = Number(info.mtimeMs);
        if (mtime<since) continue;
        if (records.length>=512 || !same(parent,await stat(folder))) fail();
        const text = mtime>now ? null : await load(file,info);
        records.push({project,name,mtime,text});
      }
      if (!same(parent,await stat(folder))) fail();
    }
    if (!same(base,await stat(dir))) fail();
  } catch { fail(); }
  return collect(records,now);
}

// Synthetic times stay relative even if a package manager reset every mtime.
export async function samples() {
  const now = Date.now();
  const file = fileURLToPath(new URL('./fixtures/examples.json',import.meta.url));
  const dir = path.dirname(file);
  if (!(await stat(dir)).isDirectory()) fail();
  const rows = JSON.parse(await load(file,await stat(file)));
  if (!Array.isArray(rows)) fail();
  return collect(rows.map(r=>({...r,mtime:now-r.ageDays*DAY})),now);
}
