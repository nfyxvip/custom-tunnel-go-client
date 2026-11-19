// 工具栏注入回归测试：模拟 YouTube 的 Trusted Types 环境
// A: 旧代码 + Trusted Types -> 应失败（复现 bug）
// B: 新代码 + Trusted Types -> 应成功
// C: 新代码 + 普通页面 -> 应成功
// D: 自愈——页面删 host 后 ensure 能补回来
// E: 导航模拟——起始页 -> YouTube，每页都是新 document
//
// 用法：node toolbar_test.js（需在 git 仓库里跑，旧代码取自 v2.3 tag）
// 背景：YouTube 发 Content-Security-Policy: require-trusted-types-for 'script'，
// 给 innerHTML 赋字符串会抛 TypeError；旧工具栏用 innerHTML 搭 Shadow DOM，
// 所以在 YouTube 上 inject() 在 appendChild 之前就抛错、工具栏和 paddingTop 全没了。
// 新工具栏全用 DOM API + CSSOM（createElement / textContent / el.style），
// 不碰 innerHTML 和 <style>，免疫 Trusted Types 和 style-src CSP。
const fs = require('fs');
const vm = require('vm');
const path = require('path');
const { execSync } = require('child_process');
const REPO = path.resolve(__dirname, '..', '..');

function extractToolbar(src) {
  const start = src.indexOf('const toolbarJS = `');
  if (start < 0) throw new Error('toolbarJS not found');
  const bodyStart = src.indexOf('`', start) + 1;
  const bodyEnd = src.indexOf('`', bodyStart); // 常量以反引号收尾，无分号
  if (bodyEnd < 0) throw new Error('toolbarJS closing backtick not found');
  return src.slice(bodyStart, bodyEnd);
}
// 旧代码取自 v2.3 tag（innerHTML 版）；新代码取自当前 main.go
const oldJS = extractToolbar(execSync('git -C ' + REPO + ' show v2.3:cmd/browser/main.go', { encoding: 'utf8' }));
const newJS = extractToolbar(fs.readFileSync(path.join(REPO, 'cmd', 'browser', 'main.go'), 'utf8'));
if (!/innerHTML/.test(oldJS)) { console.log('SETUP FAIL: 提取的旧代码里没有 innerHTML，提取可能错了'); process.exit(2); }

let TRUSTED_TYPES = false; // 全局开关，模拟站点是否发 require-trusted-types-for

class El {
  constructor(tag) {
    this.tagName = (tag || 'div').toUpperCase();
    this.children = [];
    this.style = {};
    this.id = '';
    this.value = '';
    this._listeners = {};
    this._shadow = null;
    this.parentNode = null;
  }
  appendChild(c) { this.children.push(c); c.parentNode = this; return c; }
  removeChild(c) { const i = this.children.indexOf(c); if (i >= 0) this.children.splice(i, 1); return c; }
  addEventListener(t, fn) { (this._listeners[t] = this._listeners[t] || []).push(fn); }
  dispatch(t, ev) { (this._listeners[t] || []).forEach(fn => fn(ev || {})); }
  attachShadow() { this._shadow = new ShadowRoot(); return this._shadow; }
  getElementById(id) {
    if (this.id === id) return this;
    for (const c of this.children) { const r = c.getElementById ? c.getElementById(id) : null; if (r) return r; }
    return null;
  }
}
class ShadowRoot {
  constructor() { this.children = []; }
  appendChild(c) { this.children.push(c); return c; }
  getElementById(id) {
    for (const c of this.children) { if (c.id === id) return c; const r = c.getElementById ? c.getElementById(id) : null; if (r) return r; }
    return null;
  }
}
// Trusted Types：innerHTML 赋字符串时抛错（模拟 require-trusted-types-for 'script'）
function defineInnerHTML(cls) {
  Object.defineProperty(cls.prototype, 'innerHTML', {
    configurable: true,
    get() { return this._innerHTML || ''; },
    set(v) {
      if (TRUSTED_TYPES) throw new TypeError("Failed to set the 'innerHTML' property on 'Element': This document requires 'TrustedHTML' assignment.");
      this._innerHTML = String(v);
    },
  });
}
defineInnerHTML(El);
defineInnerHTML(ShadowRoot);

function runToolbar(js, opts) {
  const url = opts.url || 'https://www.youtube.com/';
  const html = new El('html');
  const body = new El('body');
  html.appendChild(body);
  const docListeners = {};
  const doc = {
    documentElement: html,
    body,
    readyState: opts.readyState || 'complete',
    createElement(tag) { return new El(tag); },
    getElementById(id) { return html.getElementById(id); },
    addEventListener(t, fn) { (docListeners[t] = docListeners[t] || []).push(fn); },
    dispatch(t) { (docListeners[t] || []).forEach(fn => fn()); },
  };
  const winListeners = {};
  const win = {
    location: { href: url },
    history: { back() {}, forward() {} },
    addEventListener(t, fn) { (winListeners[t] = winListeners[t] || []).push(fn); },
    dispatch(t) { (winListeners[t] || []).forEach(fn => fn()); },
  };
  win.top = win;
  const intervals = [];
  let moCallback = null;
  class MutationObserverStub {
    constructor(cb) { moCallback = cb; }
    observe() {}
    disconnect() {}
  }
  const sandbox = {
    document: doc,
    window: win,
    MutationObserver: MutationObserverStub,
    setInterval(fn) { intervals.push(fn); return intervals.length; },
    clearInterval() {},
    console,
  };
  sandbox.globalThis = sandbox;
  vm.createContext(sandbox);
  vm.runInContext(js, sandbox);
  return {
    doc, win, html, body, intervals,
    fireDOMContentLoaded() { doc.dispatch('DOMContentLoaded'); },
    fireLoad() { win.dispatch('load'); },
    fireMutation() { if (moCallback) moCallback(); },
    runIntervals() { intervals.slice().forEach(fn => fn()); },
    host() { return doc.getElementById('__tunnel_tb_host'); },
    paddingBottom() { return html.style.paddingBottom; },
  };
}

let pass = 0, fail = 0;
function check(name, cond, extra) {
  if (cond) { pass++; console.log('PASS  ' + name); }
  else { fail++; console.log('FAIL  ' + name + (extra ? '  -- ' + extra : '')); }
}

// A：旧代码 + Trusted Types（YouTube）→ 应失败（复现 bug）
TRUSTED_TYPES = true;
{
  const t = runToolbar(oldJS, { url: 'https://www.youtube.com/', readyState: 'complete' });
  t.fireDOMContentLoaded(); t.runIntervals();
  check('A 旧代码在 YouTube(Trusted Types)下注入失败（复现 bug）', !t.host() && !t.paddingBottom(), 'host=' + !!t.host() + ' paddingBottom=' + t.paddingBottom());
}
// B：新代码 + Trusted Types（YouTube）→ 应成功
TRUSTED_TYPES = true;
{
  const t = runToolbar(newJS, { url: 'https://www.youtube.com/', readyState: 'complete' });
  t.fireDOMContentLoaded(); t.runIntervals();
  const h = t.host();
  check('B 新代码在 YouTube 下工具栏出现', !!h, 'host missing');
  check('B 新代码在 YouTube 下 paddingBottom=44px', t.paddingBottom() === '44px', 'paddingBottom=' + t.paddingBottom());
  if (h) {
    const bar = h._shadow && h._shadow.children[0];
    check('B 工具栏有 7 个子节点（4按钮+地址栏+2按钮）', bar && bar.children.length === 7, 'children=' + (bar && bar.children.length));
    const addr = bar && bar.children[4];
    check('B 地址栏同步了当前 URL', addr && addr.value === 'https://www.youtube.com/', 'addr.value=' + (addr && addr.value));
    check('B 地址栏是 input 且有 placeholder', addr && addr.tagName === 'INPUT' && /输入网址/.test(addr.placeholder || ''));
    check('B 按钮有文字（后退/前进/刷新/主页/前往/新窗口）', bar && ['\u25C0', '\u25B6', '\u21BB', '\u2302'].every((ch, i) => bar.children[i].textContent === ch) && bar.children[5].textContent === '前往' && bar.children[6].textContent === '\uFF0B 新窗口');
  }
}
// C：新代码 + 普通页面（起始页，无 CSP）→ 应成功
TRUSTED_TYPES = false;
{
  const t = runToolbar(newJS, { url: 'about:blank', readyState: 'complete' });
  check('C 新代码在普通页面（无 CSP）下工具栏出现', !!t.host());
  check('C 新代码在普通页面下 paddingBottom=44px', t.paddingBottom() === '44px');
}
// D：自愈——页面删掉 host 后，ensure interval 能补回来
TRUSTED_TYPES = true;
{
  const t = runToolbar(newJS, { url: 'https://www.youtube.com/', readyState: 'complete' });
  const h = t.host();
  check('D 初始注入成功', !!h);
  if (h) {
    t.html.removeChild(h);
    check('D 模拟页面删节点后 host 消失', !t.host());
    t.runIntervals(); // 触发 ensure 自检
    check('D ensure 自检把工具栏补回来了', !!t.host());
    check('D 补回来后 paddingBottom 仍在', t.paddingBottom() === '44px');
  }
}
// E：导航模拟——起始页（无 CSP）→ YouTube（Trusted Types），每页都是新 document
TRUSTED_TYPES = false;
{
  const t1 = runToolbar(newJS, { url: 'about:blank', readyState: 'complete' });
  check('E 起始页工具栏出现', !!t1.host());
  TRUSTED_TYPES = true;
  const t2 = runToolbar(newJS, { url: 'https://www.youtube.com/', readyState: 'complete' });
  check('E 导航到 YouTube 后工具栏出现', !!t2.host());
  check('E 导航到 YouTube 后 paddingBottom=44px', t2.paddingBottom() === '44px');
}
// F：新代码里不再有 innerHTML / <style>（静态检查；先去掉 // 注释行再查，避免注释里的说明词误报）
const codeOnly = newJS.split('\n').filter(l => !/^\s*\/\//.test(l)).join('\n');
check('F 新 toolbarJS 不含 innerHTML', !/innerHTML/.test(codeOnly));
check('F 新 toolbarJS 不含 <style>', !/<style/.test(codeOnly));

console.log('\n' + pass + ' passed, ' + fail + ' failed');
process.exit(fail ? 1 : 0);
