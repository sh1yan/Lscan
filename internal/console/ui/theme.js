// 在样式生效前把主题落到 <html>，避免刷新时闪一下另一套配色。
// 单独成文件是为了让页面继续满足 script-src 'self' 的 CSP，不用 inline script。
(function () {
    try {
        var t = localStorage.getItem('lscan-theme');
        if (t === 'light' || t === 'dark') document.documentElement.setAttribute('data-theme', t);
    } catch (e) { }
})();
