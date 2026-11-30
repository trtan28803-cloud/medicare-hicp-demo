// Chạy trước khi vẽ trang để không bị nháy giao diện. Để riêng file vì CSP chặn script viết trong HTML
(function () {
  var saved = null;
  try {
    saved = localStorage.getItem('medicare-theme');
  } catch (e) {}
  var prefersDark = window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches;
  document.documentElement.setAttribute('data-theme', saved || (prefersDark ? 'dark' : 'light'));
})();
