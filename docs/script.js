(() => {
  const RELEASE_API = 'https://api.github.com/repos/jojin1709/vibeguard/releases/latest';
  const FALLBACK_URL = 'https://github.com/jojin1709/vibeguard/releases/latest';

  // 1. Rules Table Severity Filter
  const filterButtons = document.querySelectorAll('.filter-btn');
  const ruleRows = document.querySelectorAll('#rules-tbody tr');

  filterButtons.forEach((btn) => {
    btn.addEventListener('click', () => {
      const target = btn.getAttribute('data-filter');
      filterButtons.forEach((b) => b.classList.remove('active'));
      btn.classList.add('active');

      ruleRows.forEach((row) => {
        const sev = row.getAttribute('data-severity');
        const show = target === 'all' || sev === target;
        row.style.display = show ? '' : 'none';
      });
    });
  });

  // 2. Copy-to-Clipboard Buttons
  const copyButtons = document.querySelectorAll('.copy-btn');
  copyButtons.forEach((btn) => {
    btn.addEventListener('click', async () => {
      const targetId = btn.getAttribute('data-copy-target');
      const el = targetId ? document.getElementById(targetId) : null;
      if (!el) return;

      const text = el.innerText.trim();
      try {
        await navigator.clipboard.writeText(text);
        const orig = btn.textContent;
        btn.textContent = 'Copied!';
        setTimeout(() => {
          btn.textContent = orig;
        }, 1800);
      } catch {
        btn.textContent = 'Copy failed';
      }
    });
  });

  // 3. Dynamic Latest GitHub Release Resolution
  async function hydrateReleaseLinks() {
    const heroWinBtn = document.getElementById('hero-win-download');
    const heroLinuxBtn = document.getElementById('hero-linux-download');
    const heroVersionBadge = document.getElementById('hero-version-badge');
    const installWinExe = document.getElementById('install-win-exe');
    const dlWinZip = document.getElementById('dl-win-zip');
    const dlLinuxDeb = document.getElementById('dl-linux-deb');
    const dlLinux = document.getElementById('dl-linux-x64');
    const dlMacArmDmg = document.getElementById('dl-macos-arm64-dmg');
    const dlMacX64Dmg = document.getElementById('dl-macos-x86_64-dmg');

    try {
      const res = await fetch(RELEASE_API, {
        headers: { Accept: 'application/vnd.github+json' },
      });
      if (!res.ok) return;

      const release = await res.json();
      const tag = typeof release.tag_name === 'string' ? release.tag_name : '';
      const assets = Array.isArray(release.assets) ? release.assets : [];

      if (tag && heroVersionBadge) {
        heroVersionBadge.textContent = `${tag.toUpperCase()} LATEST`;
      }

      const findAsset = (predicate) =>
        assets.find((a) => typeof a.name === 'string' && predicate(a.name));

      const winSetup = findAsset((n) => n.startsWith('VibeGuard-Setup-') && n.endsWith('.exe'));
      const winZip = findAsset((n) => n === 'vibeguard-windows-x86_64.zip');
      const linuxDeb = findAsset((n) => n.startsWith('vibeguard_') && n.endsWith('_amd64.deb'));
      const linuxTar = findAsset((n) => n === 'vibeguard-linux-x86_64.tar.gz');
      const macArmDmg = findAsset((n) => n.endsWith('-macos-arm64.dmg'));
      const macX64Dmg = findAsset((n) => n.endsWith('-macos-x86_64.dmg'));

      if (winSetup?.browser_download_url) {
        if (heroWinBtn) heroWinBtn.href = winSetup.browser_download_url;
        if (installWinExe) {
          installWinExe.href = winSetup.browser_download_url;
          installWinExe.textContent = `Download ${winSetup.name}`;
        }
      }
      if (winZip?.browser_download_url && dlWinZip) {
        dlWinZip.href = winZip.browser_download_url;
      }
      if (linuxDeb?.browser_download_url) {
        if (heroLinuxBtn) heroLinuxBtn.href = linuxDeb.browser_download_url;
        if (dlLinuxDeb) {
          dlLinuxDeb.href = linuxDeb.browser_download_url;
          dlLinuxDeb.textContent = `${linuxDeb.name} ↓`;
        }
      }
      if (linuxTar?.browser_download_url && dlLinux) {
        dlLinux.href = linuxTar.browser_download_url;
        dlLinux.textContent = `${linuxTar.name} ↓`;
      }
      if (macArmDmg?.browser_download_url && dlMacArmDmg) {
        dlMacArmDmg.href = macArmDmg.browser_download_url;
        dlMacArmDmg.textContent = `${macArmDmg.name} ↓`;
      }
      if (macX64Dmg?.browser_download_url && dlMacX64Dmg) {
        dlMacX64Dmg.href = macX64Dmg.browser_download_url;
        dlMacX64Dmg.textContent = `${macX64Dmg.name} ↓`;
      }
    } catch {
      // Fallback URLs remain set to the GitHub Releases latest page
      if (heroWinBtn && !heroWinBtn.href) heroWinBtn.href = FALLBACK_URL;
      if (installWinExe && !installWinExe.href) installWinExe.href = FALLBACK_URL;
    }
  }

  hydrateReleaseLinks();

  // 4. Interactive Spider-Web Mesh Canvas in Hero
  function initSpiderWeb() {
    const canvas = document.getElementById('spider-canvas');
    const hero = document.querySelector('.hero');
    if (!canvas || !hero) return;
    if (window.matchMedia('(prefers-reduced-motion: reduce)').matches) return;

    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    let width = 0;
    let height = 0;
    let nodes = [];
    const mouse = { x: -9999, y: -9999, active: false };

    function resize() {
      const rect = hero.getBoundingClientRect();
      width = rect.width;
      height = rect.height;
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      canvas.width = width * dpr;
      canvas.height = height * dpr;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

      const count = Math.max(24, Math.min(54, Math.floor((width * height) / 18000)));
      nodes = Array.from({ length: count }, (_, idx) => ({
        x: Math.random() * width,
        y: Math.random() * height,
        vx: (Math.random() - 0.5) * 0.45,
        vy: (Math.random() - 0.5) * 0.45,
        r: idx % 5 === 0 ? 3 : 2,
        accent: idx % 7 === 0 ? '#9E1B32' : idx % 5 === 0 ? '#D9A71D' : '#A8A29E',
      }));
    }

    hero.addEventListener('mousemove', (e) => {
      const rect = hero.getBoundingClientRect();
      mouse.x = e.clientX - rect.left;
      mouse.y = e.clientY - rect.top;
      mouse.active = true;
    });

    hero.addEventListener('mouseleave', () => {
      mouse.active = false;
    });

    window.addEventListener('resize', resize);
    resize();

    function draw() {
      ctx.clearRect(0, 0, width, height);

      for (let i = 0; i < nodes.length; i += 1) {
        const a = nodes[i];
        a.x += a.vx;
        a.y += a.vy;

        if (a.x < 0 || a.x > width) a.vx *= -1;
        if (a.y < 0 || a.y > height) a.vy *= -1;

        for (let j = i + 1; j < nodes.length; j += 1) {
          const b = nodes[j];
          const dx = a.x - b.x;
          const dy = a.y - b.y;
          const dist = Math.hypot(dx, dy);
          if (dist < 135) {
            const alpha = (1 - dist / 135) * 0.16;
            ctx.strokeStyle = `rgba(28, 25, 23, ${alpha.toFixed(3)})`;
            ctx.lineWidth = 1;
            ctx.beginPath();
            ctx.moveTo(a.x, a.y);
            ctx.lineTo(b.x, b.y);
            ctx.stroke();
          }
        }

        if (mouse.active) {
          const mdx = a.x - mouse.x;
          const mdy = a.y - mouse.y;
          const mdist = Math.hypot(mdx, mdy);
          if (mdist < 170) {
            const alpha = (1 - mdist / 170) * 0.35;
            ctx.strokeStyle = `rgba(158, 27, 50, ${alpha.toFixed(3)})`;
            ctx.lineWidth = 1.15;
            ctx.beginPath();
            ctx.moveTo(a.x, a.y);
            ctx.lineTo(mouse.x, mouse.y);
            ctx.stroke();
          }
        }

        ctx.fillStyle = a.accent;
        ctx.beginPath();
        ctx.arc(a.x, a.y, a.r, 0, Math.PI * 2);
        ctx.fill();
      }

      requestAnimationFrame(draw);
    }

    draw();
  }

  initSpiderWeb();
})();
