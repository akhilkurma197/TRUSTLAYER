(() => {
  'use strict';

  // Guard against accidental duplicate script inclusion on any application page.
  if (window.__trustLayerMatrixRain) return;
  window.__trustLayerMatrixRain = true;

  const canvas = document.createElement('canvas');
  canvas.id = 'matrix-bg';
  canvas.setAttribute('aria-hidden', 'true');
  document.body.prepend(canvas);

  const context = canvas.getContext('2d', { alpha: true });
  if (!context) return;

  const glyphs = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz<>/{}[];:+=-*%$#@';
  const cellWidth = 12;
  const cellHeight = 14;
  const maxDpr = 1.25;
  let streams = [];
  let width = 0;
  let height = 0;
  let raf = 0;
  let lastPaint = 0;
  let isHidden = document.hidden;
  const reducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)');

  function resize() {
    const dpr = Math.min(window.devicePixelRatio || 1, maxDpr);
    width = window.innerWidth;
    height = window.innerHeight;
    canvas.width = Math.round(width * dpr);
    canvas.height = Math.round(height * dpr);
    context.setTransform(dpr, 0, 0, dpr, 0, 0);
    context.fillStyle = '#020503';
    context.fillRect(0, 0, width, height);

    const count = Math.ceil(width / cellWidth);
    streams = Array.from({ length: count }, (_, column) => ({
      x: column * cellWidth,
      head: Math.random() * (height / cellHeight),
      speed: .22 + Math.random() * .62,
      trail: 12 + Math.floor(Math.random() * 22),
      brightness: .62 + Math.random() * .36,
      tick: Math.floor(Math.random() * 3)
    }));
    if (reducedMotion.matches && !isHidden) draw();
  }

  function draw() {
    if (isHidden) {
      raf = 0;
      return;
    }
    const now = performance.now();
    if (!reducedMotion.matches && now - lastPaint < 1000 / 30) {
      raf = requestAnimationFrame(draw);
      return;
    }
    lastPaint = now;

    // Short trails preserve contrast while the many independently moving streams
    // keep the field dense and continuously changing like the supplied reference.
    context.fillStyle = 'rgba(1, 4, 2, .16)';
    context.fillRect(0, 0, width, height);
    context.font = '12px ui-monospace, Consolas, monospace';
    context.textBaseline = 'top';

    for (const stream of streams) {
      stream.tick++;
      if (stream.tick % 3 === 0) {
        const headRow = Math.floor(stream.head);
        for (let offset = 0; offset < stream.trail; offset++) {
          const row = headRow - offset;
          const y = row * cellHeight;
          if (row < 0 || y >= height) continue;
          const fade = 1 - offset / stream.trail;
          const alpha = Math.max(.28, fade * stream.brightness);
          const glyph = glyphs[(Math.random() * glyphs.length) | 0];
          context.fillStyle = offset === 0
            ? `rgba(218, 255, 225, ${Math.min(1, alpha)})`
            : `rgba(0, 255, ${64 + ((offset * 7) % 90)}, ${alpha})`;
          context.fillText(glyph, stream.x, y);
        }
      }
      if (!reducedMotion.matches) stream.head += stream.speed;
      if (!reducedMotion.matches && (stream.head - stream.trail) * cellHeight > height) {
        stream.head = -Math.random() * (height / cellHeight);
        stream.speed = .22 + Math.random() * .62;
        stream.trail = 12 + Math.floor(Math.random() * 22);
        stream.brightness = .62 + Math.random() * .36;
      }
    }

    if (!reducedMotion.matches) raf = requestAnimationFrame(draw);
    else raf = 0;
  }

  function start() {
    if (!isHidden && !reducedMotion.matches && !raf) raf = requestAnimationFrame(draw);
  }

  function stop() {
    if (raf) cancelAnimationFrame(raf);
    raf = 0;
  }

  function onMotionChange() {
    if (reducedMotion.matches) {
      stop();
      draw();
    } else start();
  }

  function onVisibilityChange() {
    isHidden = document.hidden;
    isHidden ? stop() : (reducedMotion.matches ? draw() : start());
  }

  function onPageHide() { stop(); }

  function onPageShow() {
    isHidden = document.hidden;
    isHidden ? stop() : (reducedMotion.matches ? draw() : start());
  }

  function onPageUnload() {
    stop();
    window.removeEventListener('resize', resize);
    document.removeEventListener('visibilitychange', onVisibilityChange);
    window.removeEventListener('pagehide', onPageHide);
    window.removeEventListener('pageshow', onPageShow);
    reducedMotion.removeEventListener?.('change', onMotionChange);
    window.__trustLayerMatrixRain = false;
  }

  resize();
  if (reducedMotion.matches) draw();
  else start();
  window.addEventListener('resize', resize, { passive: true });
  document.addEventListener('visibilitychange', onVisibilityChange);
  reducedMotion.addEventListener?.('change', onMotionChange);
  window.addEventListener('pagehide', onPageHide);
  window.addEventListener('pageshow', onPageShow);
  window.addEventListener('unload', onPageUnload, { once: true });
})();
