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
      if (linuxDeb?.browser_download_url && dlLinuxDeb) {
        dlLinuxDeb.href = linuxDeb.browser_download_url;
        dlLinuxDeb.textContent = `${linuxDeb.name} ↗`;
      }
      if (linuxTar?.browser_download_url && dlLinux) {
        dlLinux.href = linuxTar.browser_download_url;
      }
      if (macArmDmg?.browser_download_url && dlMacArmDmg) {
        dlMacArmDmg.href = macArmDmg.browser_download_url;
        dlMacArmDmg.textContent = `${macArmDmg.name} ↗`;
      }
      if (macX64Dmg?.browser_download_url && dlMacX64Dmg) {
        dlMacX64Dmg.href = macX64Dmg.browser_download_url;
        dlMacX64Dmg.textContent = `${macX64Dmg.name} ↗`;
      }
    } catch {
      // Fallback URLs remain set to the GitHub Releases latest page
      if (heroWinBtn && !heroWinBtn.href) heroWinBtn.href = FALLBACK_URL;
      if (installWinExe && !installWinExe.href) installWinExe.href = FALLBACK_URL;
    }
  }

  hydrateReleaseLinks();
})();
