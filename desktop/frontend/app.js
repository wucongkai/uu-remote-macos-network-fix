(() => {
  const $ = (id) => document.getElementById(id);

  const REPO_URL = 'https://github.com/wucongkai/uu-remote-macos-network-fix';

  const el = {
    statusDot: $('statusDot'),
    statusHeading: $('statusHeading'),
    versionTag: $('versionTag'),
    updateBadgeBtn: $('updateBadgeBtn'),
    listenAddr: $('listenAddr'),
    copyInlineBtn: $('copyInlineBtn'),
    startBtn: $('startBtn'),
    stopBtn: $('stopBtn'),
    testBtn: $('testBtn'),
    loginStartToggle: $('loginStartToggle'),
    enableP2PToggle: $('enableP2PToggle'),
    feedbackLine: $('feedbackLine'),
    openUUBtn: $('openUUBtn'),
    guideBtn: $('guideBtn'),
    mainCheckUpdateBtn: $('mainCheckUpdateBtn'),
    guideModal: $('guideModal'),
    closeGuideBtn: $('closeGuideBtn'),
    copySummaryBtn: $('copySummaryBtn'),
    modalPortText: $('modalPortText'),
    modalVersionText: $('modalVersionText'),
    updateStatusText: $('updateStatusText'),
    checkUpdateBtn: $('checkUpdateBtn'),
    installUpdateBtn: $('installUpdateBtn'),
    downloadUpdateBtn: $('downloadUpdateBtn'),
    portInput: $('portInput'),
    savePortBtn: $('savePortBtn'),
    openLogDirBtn: $('openLogDirBtn'),
    logContainer: $('logContainer'),
    toast: $('toast'),
  };

  let currentState = {
    version: '',
    running: false,
    port: 17891,
    listenAddr: '127.0.0.1:17891',
    loginStart: true,
    enableP2P: true,
    lastError: '',
    update: null,
  };

  let toastTimer = null;
  function showToast(msg) {
    el.toast.textContent = msg;
    el.toast.classList.remove('hidden');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.toast.classList.add('hidden'), 2000);
  }

  function setFeedback(text, kind) {
    el.feedbackLine.textContent = text;
    el.feedbackLine.className = 'feedback-line' + (kind ? ' ' + kind : '');
  }

  const defaultFeedbackNodes = Array.from(el.feedbackLine.childNodes, (n) => n.cloneNode(true));

  function renderDefaultFeedback() {
    el.feedbackLine.className = 'feedback-line';
    el.feedbackLine.replaceChildren(...defaultFeedbackNodes.map((n) => n.cloneNode(true)));
  }

  async function openGitHubURL(url, errPrefix) {
    const app = backend();
    if (!app) return;
    try {
      await app.OpenUpdateURL(url);
    } catch (err) {
      showToast((errPrefix || '打开链接失败：') + err);
    }
  }

  el.feedbackLine.addEventListener('click', (e) => {
    if (!e.target.closest('button.feedback-link')) return;
    openGitHubURL(REPO_URL, '打开链接失败：');
  });

  function backend() {
    return window.go && window.go.main && window.go.main.App;
  }

  async function copyText(text, label) {
    try {
      if (window.runtime && window.runtime.ClipboardSetText) {
        await window.runtime.ClipboardSetText(text);
      } else if (navigator.clipboard) {
        await navigator.clipboard.writeText(text);
      }
      showToast(label || '已复制');
    } catch (err) {
      showToast('复制失败：' + err);
    }
  }

  let updateInProgress = false;
  let fallbackToManualDownload = false;

  function renderUpdate(update) {
    if (!update) {
      el.updateBadgeBtn.classList.add('hidden');
      el.installUpdateBtn.classList.add('hidden');
      el.downloadUpdateBtn.classList.add('hidden');
      return;
    }
    if (update.message && !updateInProgress) {
      el.updateStatusText.textContent = update.message;
    }
    if (update.hasUpdate) {
      const canAuto = !!update.canAutoInstall && !fallbackToManualDownload;
      if (!updateInProgress) {
        el.updateBadgeBtn.textContent = canAuto
          ? `立即更新 ${update.latestVersion}`
          : `手动下载 ${update.latestVersion}`;
      }
      el.updateBadgeBtn.classList.remove('hidden');
      el.downloadUpdateBtn.classList.remove('hidden');
      if (canAuto) {
        el.installUpdateBtn.classList.remove('hidden');
      } else {
        el.installUpdateBtn.classList.add('hidden');
      }
    } else {
      el.updateBadgeBtn.classList.add('hidden');
      el.installUpdateBtn.classList.add('hidden');
      el.downloadUpdateBtn.classList.add('hidden');
    }
  }

  function renderState(state) {
    if (!state) return;
    currentState = state;

    if (state.version) {
      el.versionTag.textContent = state.version;
      el.modalVersionText.textContent = state.version;
    }
    renderUpdate(state.update);

    el.statusDot.className = 'status-dot ' + (state.running ? 'running' : 'stopped');
    el.statusHeading.textContent = state.running ? '应用版适配服务运行中' : '应用版适配服务已停止';

    el.listenAddr.textContent = '127.0.0.1 : ' + state.port;
    el.modalPortText.textContent = String(state.port);
    if (document.activeElement !== el.portInput) {
      el.portInput.value = String(state.port);
    }

    el.startBtn.textContent = state.running ? '已启动' : '启动';
    el.startBtn.disabled = !!state.running;
    el.stopBtn.disabled = !state.running;
    el.loginStartToggle.checked = !!state.loginStart;
    el.enableP2PToggle.checked = !!state.enableP2P;

    if (state.lastError) {
      setFeedback(state.lastError, 'fail');
    }
  }

  function renderLogs(entries) {
    el.logContainer.innerHTML = '';
    if (!entries || entries.length === 0) {
      el.logContainer.textContent = '暂无日志记录';
      return;
    }
    const frag = document.createDocumentFragment();
    for (const entry of entries) {
      const div = document.createElement('div');
      div.className = 'log-line';
      div.textContent = `${entry.time} [${entry.level}] ${entry.message}`;
      frag.appendChild(div);
    }
    el.logContainer.appendChild(frag);
    el.logContainer.scrollTop = el.logContainer.scrollHeight;
  }

  function appendLog(entry) {
    const div = document.createElement('div');
    div.className = 'log-line';
    div.textContent = `${entry.time} [${entry.level}] ${entry.message}`;
    if (el.logContainer.textContent === '暂无日志记录') {
      el.logContainer.textContent = '';
    }
    el.logContainer.appendChild(div);
    while (el.logContainer.children.length > 200) {
      el.logContainer.removeChild(el.logContainer.firstChild);
    }
    el.logContainer.scrollTop = el.logContainer.scrollHeight;
  }

  el.startBtn.addEventListener('click', async () => {
    const app = backend();
    if (!app) return;
    el.startBtn.disabled = true;
    try {
      const port = parseInt(el.portInput.value, 10) || currentState.port || 17891;
      await app.StartProxy(port);
      renderDefaultFeedback();
      renderState(await app.GetState());
    } catch (err) {
      setFeedback('启动失败：' + err, 'fail');
      renderState(await app.GetState());
    }
  });

  el.stopBtn.addEventListener('click', async () => {
    const app = backend();
    if (!app) return;
    el.stopBtn.disabled = true;
    try {
      await app.StopProxy();
      renderDefaultFeedback();
      renderState(await app.GetState());
    } catch (err) {
      setFeedback('停止失败：' + err, 'fail');
      renderState(await app.GetState());
    }
  });

  el.testBtn.addEventListener('click', async () => {
    const app = backend();
    if (!app) return;
    el.testBtn.disabled = true;
    el.testBtn.textContent = '检测中...';
    setFeedback('正在通过本机适配检测 UU 官方服务器连通性...', '');
    try {
      const res = await app.TestConnectivity();
      setFeedback(res.message, res.ok ? 'ok' : 'fail');
    } catch (err) {
      setFeedback('检测异常：' + err, 'fail');
    } finally {
      el.testBtn.disabled = false;
      el.testBtn.textContent = '检测连接';
    }
  });

  el.loginStartToggle.addEventListener('change', async () => {
    const app = backend();
    if (!app) return;
    try {
      await app.SetLoginStart(el.loginStartToggle.checked);
      showToast(el.loginStartToggle.checked ? '已开启登录自动启动' : '已关闭登录自动启动');
    } catch (err) {
      showToast('设置失败：' + err);
      renderState(await app.GetState());
    }
  });

  el.enableP2PToggle.addEventListener('change', async () => {
    const app = backend();
    if (!app) return;
    const enabled = el.enableP2PToggle.checked;
    el.enableP2PToggle.disabled = true;
    try {
      await app.SetEnableP2P(enabled);
      showToast(enabled ? '已开启 SOCKS5 UDP / P2P 转发' : '已关闭 SOCKS5 UDP / P2P 转发');
    } catch (err) {
      showToast('设置失败：' + err);
      renderState(await app.GetState());
    } finally {
      el.enableP2PToggle.disabled = false;
    }
  });

  const copyAddr = () => {
    copyText('127.0.0.1:' + currentState.port, '已复制 127.0.0.1:' + currentState.port);
  };
  el.listenAddr.addEventListener('click', copyAddr);
  el.copyInlineBtn.addEventListener('click', copyAddr);

  el.openUUBtn.addEventListener('click', async () => {
    const app = backend();
    if (!app) return;
    try {
      await app.OpenUURemote();
    } catch (err) {
      showToast(String(err));
    }
  });

  el.guideBtn.addEventListener('click', async () => {
    el.guideModal.classList.remove('hidden');
    const app = backend();
    if (app) {
      renderLogs(await app.GetLogs());
    }
  });

  const closeModal = () => el.guideModal.classList.add('hidden');
  el.closeGuideBtn.addEventListener('click', closeModal);
  el.guideModal.addEventListener('click', (e) => {
    if (e.target === el.guideModal) closeModal();
  });

  el.copySummaryBtn.addEventListener('click', () => {
    const text = [
      'UU 远程网络代理设置：',
      '模式：手动设置',
      '类型：SOCKS5',
      '服务器：127.0.0.1',
      '端口：' + currentState.port,
    ].join('\n');
    copyText(text, '已复制代理配置');
  });

  el.savePortBtn.addEventListener('click', async () => {
    const app = backend();
    if (!app) return;
    const port = parseInt(el.portInput.value, 10);
    if (!port || port < 1024 || port > 65535) {
      showToast('请输入 1024 ~ 65535 之间的端口');
      return;
    }
    try {
      await app.SavePort(port);
      renderState(await app.GetState());
      showToast('端口已更新为 ' + port);
    } catch (err) {
      showToast('更新端口失败：' + err);
    }
  });

  const openReleasePage = () => {
    const url = (currentState.update && currentState.update.releaseUrl) || '';
    return openGitHubURL(url, '打开下载页失败：');
  };

  function setUpdateButtonsBusy(busy) {
    updateInProgress = busy;
    el.mainCheckUpdateBtn.disabled = busy;
    el.checkUpdateBtn.disabled = busy;
    el.installUpdateBtn.disabled = busy;
    el.updateBadgeBtn.disabled = busy;
  }

  const runInstallUpdate = async () => {
    const app = backend();
    if (!app || updateInProgress) return;
    const upd = currentState.update;
    if (!upd || !upd.hasUpdate) return;
    if (!upd.canAutoInstall || fallbackToManualDownload) {
      await openReleasePage();
      return;
    }

    setUpdateButtonsBusy(true);
    el.updateBadgeBtn.textContent = '更新中...';
    el.installUpdateBtn.textContent = '更新中...';
    setFeedback(`正在下载并校验 ${upd.latestVersion}...`, '');
    el.updateStatusText.textContent = `正在下载并校验 ${upd.latestVersion}...`;
    try {
      await app.InstallUpdate();
      setFeedback('校验通过，正在重启到新版本...', 'ok');
      el.updateStatusText.textContent = '校验通过，正在重启到新版本...';
    } catch (err) {
      fallbackToManualDownload = true;
      const msg = String(err).replace(/^Error:\s*/, '');
      setFeedback('自动更新失败：' + msg + '（可点击右上角按钮手动下载）', 'fail');
      el.updateStatusText.textContent = '自动更新失败：' + msg;
      setUpdateButtonsBusy(false);
      el.installUpdateBtn.textContent = '立即更新';
      renderUpdate(currentState.update);
    }
  };

  const runManualCheckUpdate = async () => {
    const app = backend();
    if (!app || updateInProgress) return;
    fallbackToManualDownload = false;
    el.mainCheckUpdateBtn.disabled = true;
    el.checkUpdateBtn.disabled = true;
    el.mainCheckUpdateBtn.textContent = '检查中...';
    el.checkUpdateBtn.textContent = '检查中...';
    setFeedback('正在连接 GitHub 检查最新版本...', '');
    el.updateStatusText.textContent = '正在连接 GitHub 检查最新版本...';
    try {
      const res = await app.CheckForUpdates();
      if (res && res.checked) {
        currentState.update = res;
        renderUpdate(res);
        setFeedback(res.message, res.hasUpdate ? 'ok' : '');
        if (res.hasUpdate) {
          showToast(res.canAutoInstall ? `发现 ${res.latestVersion}，点击右上角即可自动更新` : `发现 ${res.latestVersion}，可前往下载`);
        } else {
          showToast(res.message);
        }
      } else if (res && res.message) {
        el.updateStatusText.textContent = res.message;
        setFeedback(res.message, 'fail');
      }
    } catch (err) {
      const msg = '检查更新失败：' + err;
      el.updateStatusText.textContent = msg;
      setFeedback(msg, 'fail');
    } finally {
      el.mainCheckUpdateBtn.disabled = false;
      el.checkUpdateBtn.disabled = false;
      el.mainCheckUpdateBtn.textContent = '检查更新';
      el.checkUpdateBtn.textContent = '检查更新';
    }
  };

  el.updateBadgeBtn.addEventListener('click', runInstallUpdate);
  el.installUpdateBtn.addEventListener('click', runInstallUpdate);
  el.downloadUpdateBtn.addEventListener('click', openReleasePage);
  el.mainCheckUpdateBtn.addEventListener('click', runManualCheckUpdate);
  el.checkUpdateBtn.addEventListener('click', runManualCheckUpdate);

  el.openLogDirBtn.addEventListener('click', async () => {
    const app = backend();
    if (!app) return;
    try {
      await app.OpenLogDir();
    } catch (err) {
      showToast('打开失败：' + err);
    }
  });

  async function init() {
    const app = backend();
    if (!app) {
      setTimeout(init, 100);
      return;
    }
    if (window.runtime && window.runtime.EventsOn) {
      window.runtime.EventsOn('state:changed', renderState);
      window.runtime.EventsOn('log:entry', appendLog);
      window.runtime.EventsOn('update:progress', (p) => {
        if (!p || !p.message) return;
        el.updateStatusText.textContent = p.message;
        if (p.stage === 'error') {
          setFeedback(p.message, 'fail');
        } else if (p.stage === 'restarting' || p.stage === 'installing') {
          setFeedback(p.message, 'ok');
          el.updateBadgeBtn.textContent = '重启中...';
        } else {
          setFeedback(p.message, '');
          if (p.stage === 'downloading' && p.percent > 0) {
            el.updateBadgeBtn.textContent = `下载 ${p.percent}%`;
          }
        }
      });
    }
    const [state, logs] = await Promise.all([app.GetState(), app.GetLogs()]);
    renderState(state);
    renderLogs(logs);
  }

  window.addEventListener('DOMContentLoaded', init);
})();
