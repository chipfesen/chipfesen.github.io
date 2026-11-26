/* 给代码块加右上角「复制」按钮。
   只在 front matter 写了 `copy_code: true` 的文章里加载（见 _layouts/post.html）。

   选择器只取最外层容器，避免嵌套命中导致一个代码块冒出两个按钮：
   rouge 的默认结构是  div.highlighter-rouge > div.highlight > pre > code，
   kramdown 配 block 选项时则是 figure.highlight > ... ；裸 <pre> 另外兜底。 */
(function () {
  var content = document.querySelector('.post-content');
  if (!content) return;

  var blocks = [].slice.call(content.querySelectorAll('.highlighter-rouge, figure.highlight'));

  // 兜底：没有被高亮器包起来的裸 pre
  [].forEach.call(content.querySelectorAll('pre'), function (pre) {
    if (!pre.closest('.highlighter-rouge, figure.highlight')) blocks.push(pre);
  });

  function copyText(text, done) {
    function fallback() {
      var ta = document.createElement('textarea');
      ta.value = text;
      ta.setAttribute('readonly', '');
      ta.style.position = 'fixed';
      ta.style.top = '-1000px';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      var ok = false;
      try { ok = document.execCommand('copy'); } catch (e) { ok = false; }
      document.body.removeChild(ta);
      done(ok);
    }
    if (navigator.clipboard && window.isSecureContext) {
      navigator.clipboard.writeText(text).then(function () { done(true); }, fallback);
    } else {
      fallback();
    }
  }

  blocks.forEach(function (block) {
    if (block.querySelector('.code-copy')) return;   // 幂等：重复执行不会加两个按钮
    var code = block.querySelector('code') || block.querySelector('pre');
    if (!code) return;

    block.classList.add('code-block');

    var btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'code-copy';
    btn.textContent = '复制';
    btn.title = '复制这段代码';
    btn.setAttribute('aria-label', '复制代码');

    var timer = null;
    btn.addEventListener('click', function () {
      var text = code.innerText || code.textContent || '';
      copyText(text.replace(/\n+$/, ''), function (ok) {
        btn.textContent = ok ? '已复制' : '复制失败';
        btn.classList.toggle('is-copied', ok);
        clearTimeout(timer);
        timer = setTimeout(function () {
          btn.textContent = '复制';
          btn.classList.remove('is-copied');
        }, 1600);
      });
    });

    block.appendChild(btn);
  });
})();
