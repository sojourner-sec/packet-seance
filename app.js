// =============================================================================
// app.js — Packet Séance state machine, UI wiring, and pcap pipeline
// Depends (in load order): samples.js, pcap.js, detectors.js, story.js, audio.js
// =============================================================================

// ─── Zone positions for the planchette ───────────────────────────────────────
// Computed live from the actual zone elements so they always match the layout.

function getZonePosition(zoneName) {
  const board = document.getElementById('spirit-board');
  const zone  = document.querySelector('[data-zone="' + zoneName + '"]');
  if (!board || !zone) return null;
  const br = board.getBoundingClientRect();
  const zr = zone.getBoundingClientRect();
  // Centre of the zone as a percentage of the board dimensions.
  const cx = ((zr.left - br.left + zr.width  / 2) / br.width  * 100).toFixed(2) + '%';
  const cy = ((zr.top  - br.top  + zr.height / 2) / br.height * 100).toFixed(2) + '%';
  return { x: cx, y: cy };
}

// Map finding type strings to spirit-board zone names.
const FINDING_ZONES = {
  PortScan: 'recon',
  PingSweep: 'recon',
  SuspiciousDns: 'dns',
  CleartextCredentials: 'cleartext',
  ArpSpoofing: 'lateral',
};

// ─── Application state (8.1) ─────────────────────────────────────────────────
// sessionStatus: explicit 3-value gate used by sample buttons.
//   'idle'    — nothing running, ready to start
//   'running' — summoning/calm/strike in progress
//   'done'    — analysis finished (calm or strike phase settled)
// (state.phase keeps its existing finer values for all other logic)

var sessionStatus = 'idle'; // 'idle' | 'running' | 'done'

let state = {
  phase: 'idle',   // 'idle' | 'summoning' | 'calm' | 'strike'
  packets: null,     // DecodedPacket[] | null
  summary: null,     // Summary | null
  findings: [],       // Finding[]
  droneHandle: null,     // { stop: function } | null
  strikeArmed: false,
  strikeTimer: null,
  strikeFired: false,
  _pendingBuffer: null,    // ArrayBuffer stored when file is loaded but not yet summoned
  _pcapngTimer: null,     // auto-hide timer for #pcapng-msg
  _errorTimer: null,     // auto-hide timer for #error-msg
};

// ─── Phase helper ─────────────────────────────────────────────────────────────

function setPhase(phase) {
  document.body.dataset.phase = phase;
  state.phase = phase;
}

// ─── Planchette movement ──────────────────────────────────────────────────────

function setPlanchetteZone(zone) {
  const planchette = document.getElementById('planchette');
  if (!planchette) return;
  const pos = getZonePosition(zone);
  if (!pos) return;
  planchette.style.transform =
    'translate(calc(' + pos.x + ' - 50%), calc(' + pos.y + ' - 50%))';
}

// ─── Message helpers ──────────────────────────────────────────────────────────

// Show the "no file" notice for 3 s without changing state.phase (8.11 / task spec).
function showEmptyInputMessage() {
  const msg = document.getElementById('empty-input-msg');
  if (!msg) return;
  msg.hidden = false;
  setTimeout(function () { msg.hidden = true; }, 3000);
}

// Show the pcapng notice for 6 s; phase stays 'idle' (8.8).
function showPcapngMessage() {
  const el = document.getElementById('pcapng-msg');
  if (!el) return;
  // Cancel any in-flight hide timer so a repeat call restarts the countdown.
  if (state._pcapngTimer !== null) {
    clearTimeout(state._pcapngTimer);
  }
  el.hidden = false;
  state._pcapngTimer = setTimeout(function () {
    el.hidden = true;
    state._pcapngTimer = null;
  }, 6000);
}

// Show a generic error message for 5 s; phase stays 'idle' (8.8).
function showErrorMessage(msg) {
  const el = document.getElementById('error-msg');
  if (!el) return;
  // Cancel any in-flight hide timer so a repeat call restarts the countdown.
  if (state._errorTimer !== null) {
    clearTimeout(state._errorTimer);
  }
  if (msg) el.textContent = msg;
  el.hidden = false;
  state._errorTimer = setTimeout(function () {
    el.hidden = true;
    state._errorTimer = null;
  }, 5000);
}

// ─── Clipboard helpers ────────────────────────────────────────────────────────

function showCopyConfirmation() {
  const confirm = document.getElementById('copy-confirm');
  if (!confirm) return;
  confirm.hidden = false;
  setTimeout(function () { confirm.hidden = true; }, 1500);
}

// Update the one-line caption under the spirit board.
function setBoardCaption(text) {
  const el = document.getElementById('board-caption');
  if (el) el.textContent = text;
}

function _fallbackCopy(text) {
  try {
    const temp = document.createElement('textarea');
    temp.value = text;
    temp.style.position = 'fixed';
    temp.style.opacity = '0';
    document.body.appendChild(temp);
    temp.select();
    const ok = document.execCommand('copy');
    document.body.removeChild(temp);
    if (ok) { 
      showCopyConfirmation(); 
      return; 
    }
  } catch (err) { 
    console.warn('execCommand copy failed:', err);
  }
  
  // Last resort: visually select the summary panel text and notify user.
  const panel = document.getElementById('summary-panel');
  if (panel) {
    const range = document.createRange();
    range.selectNodeContents(panel);
    const sel = window.getSelection();
    if (sel) { 
      sel.removeAllRanges(); 
      sel.addRange(range); 
    }
  }
  
  // Show brief failure message.
  const confirm = document.getElementById('copy-confirm');
  if (confirm) {
    confirm.textContent = 'Copy failed — text selected';
    confirm.hidden = false;
    setTimeout(function () { 
      confirm.textContent = 'Copied to clipboard';
      confirm.hidden = true; 
    }, 2000);
  }
}

// ─── Visual flash ─────────────────────────────────────────────────────────────

function triggerFlash() {
  var reducedMotion = window.matchMedia &&
    window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  if (!reducedMotion) {
    // Cold-white-blue flash: instant on, fade out over ~120 ms.
    document.body.classList.add('strike-flash');
    setTimeout(function () {
      document.body.classList.remove('strike-flash');
    }, 120);

    // Screen shake: short 250 ms keyframe animation.
    document.body.classList.add('strike-shake');
    setTimeout(function () {
      document.body.classList.remove('strike-shake');
    }, 260); // slightly longer than animation so it always completes
  }
  // prefers-reduced-motion: skip flash and shake entirely —
  // the audio (already a quieter path without dead-air drama) is enough.
}
  // ─── Pointer proximity — immediate strike trigger ─────────────────────────────

  function pointerNearInput() {
    // Ignore proximity events fired during our own programmatic scroll.
    if (_revealScrolling) return;
    if (state.strikeArmed && !state.strikeFired && state.phase === 'calm') {
      _triggerStrike();
    }
  }

  // ─── copySummary (8.4) ────────────────────────────────────────────────────────

  function copySummary() {
    // Allow copying in both calm and strike phases — after a strike the user
    // is still looking at the summary and should be able to copy it.
    if (state.phase !== 'calm' && state.phase !== 'strike') return;

    // Read CURRENT state data at click time, not captured closure.
    var text = _buildSummaryText();

    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text)
        .then(showCopyConfirmation)
        .catch(function (err) { 
          console.warn('Clipboard write failed:', err);
          _fallbackCopy(text); 
        });
    } else {
      _fallbackCopy(text);
    }

    // Arm the delayed strike on first copy click.
    if (state.strikeArmed && !state.strikeFired && state.strikeTimer === null) {
      state.strikeTimer = setTimeout(_triggerStrike, 4000);
    }
  }

  // Build a clean plain-text version of the summary from state data (not DOM).
  function _buildSummaryText() {
    var lines = [];

    // Helper: ensure a sentence ends with . ? or !
    function _ensurePeriod(s) {
      s = s.replace(/\s+/g, ' ').trim();
      if (!s) return s;
      if (!/[.?!]$/.test(s)) s = s + '.';
      return s;
    }

    // ── Section 1: ghost-story paragraph ─────────────────────────────────────
    lines.push(_ensurePeriod(generateSummaryStory(state.summary)));

    // ── Section 2: stats ──────────────────────────────────────────────────────
    var s = state.summary || {};
    var dur = s.durationSeconds > 0
      ? (Math.round(s.durationSeconds * 10) / 10).toFixed(1) + ' s'
      : 'a fleeting moment';
    var statSentences = ['Packets: ' + (s.totalPackets || 0) + '.', 'Duration: ' + dur + '.'];

    var counts = s.protocolCounts || {};
    var protoNames = ['tcp', 'udp', 'dns', 'icmp', 'arp', 'ipv4', 'unknown'];
    var protoParts = [];
    protoNames.forEach(function (p) {
      var n = counts[p] || 0;
      if (n > 0) protoParts.push(p.toUpperCase() + ': ' + n);
    });
    if (protoParts.length > 0) {
      statSentences.push('Protocols — ' + protoParts.join(', ') + '.');
    }

    if (s.truncated) {
      statSentences.push('Note: capture truncated to 50,000 packets.');
    }
    if (s.skipped > 0) {
      statSentences.push(s.skipped + ' malformed packets skipped.');
    }

    lines.push(statSentences.join(' '));

    // ── Section 3: top talkers ────────────────────────────────────────────────
    var talkers = s.topTalkers || [];
    if (talkers.length > 0) {
      var talkerParts = talkers.slice(0, 5).map(function (t) {
        return t.ip + ' (' + t.count + ' pkts)';
      });
      lines.push('Top talkers: ' + talkerParts.join(', ') + '.');
    }

    // ── Section 4: findings ───────────────────────────────────────────────────
    if (state.findings && state.findings.length > 0) {
      state.findings.forEach(function (finding) {
        var narratives = generateFindingStory(finding);
        var label = finding.type ? finding.type.replace(/([A-Z])/g, ' $1').trim() : 'Unknown';
        var severity = finding.severity ? ' [' + finding.severity + ']' : '';
        var block = [
          label + severity,
          _ensurePeriod(narratives.story),
          'What really happened: ' + _ensurePeriod(narratives.explanation),
          "Defender's tip: " + _ensurePeriod(narratives.tip)
        ].join(' ');
        lines.push(block);
      });
    } else if (state.summary) {
      lines.push(_ensurePeriod(generatePeacefulStory(state.summary)));
    }

    return lines.join('\n\n');
  }

  // ─── showSummary (8.6) ────────────────────────────────────────────────────────

  function showSummary(summary, storyText) {
    const panel = document.getElementById('summary-panel');
    if (!panel) return;

    // Clear any previous content from the summary panel.
    while (panel.firstChild) panel.removeChild(panel.firstChild);

    // Also clear findings list from any previous run.
    const prevFindings = document.getElementById('findings-list');
    if (prevFindings) {
      while (prevFindings.firstChild) prevFindings.removeChild(prevFindings.firstChild);
      prevFindings.hidden = true;
    }

    // Title heading.
    const titleEl = document.createElement('h2');
    titleEl.className = 'summary-title';
    titleEl.textContent = 'What the Wire Revealed';
    panel.appendChild(titleEl);

    // Ghost-story paragraph — shown first for narrative flow.
    const story = document.createElement('p');
    story.textContent = storyText;
    story.className = 'summary-story';
    panel.appendChild(story);

    // Stats grid: total packets, duration.
    const dur = summary.durationSeconds > 0
      ? (Math.round(summary.durationSeconds * 10) / 10).toFixed(1) + ' s'
      : 'a fleeting moment';

    const statsGrid = document.createElement('div');
    statsGrid.className = 'summary-stats';

    function _addStat(label, value) {
      const cell = document.createElement('div');
      cell.className = 'summary-stat';
      const lbl = document.createElement('span');
      lbl.className = 'summary-stat-label';
      lbl.textContent = label;
      const val = document.createElement('span');
      val.className = 'summary-stat-value';
      val.textContent = value;
      cell.appendChild(lbl);
      cell.appendChild(val);
      statsGrid.appendChild(cell);
    }

    _addStat('Packets', String(summary.totalPackets));
    _addStat('Duration', dur);

    // Protocol breakdown as stat cells.
    const counts = summary.protocolCounts || {};
    const protos = ['tcp', 'udp', 'dns', 'icmp', 'arp', 'ipv4', 'unknown'];
    protos.forEach(function (proto) {
      const n = counts[proto] || 0;
      if (n > 0) _addStat(proto.toUpperCase(), String(n));
    });

    panel.appendChild(statsGrid);

    // Truncation / skipped notices.
    if (summary.truncated) {
      const truncNote = document.createElement('p');
      truncNote.textContent = 'Note: capture truncated to 50,000 packets.';
      truncNote.className = 'summary-story';
      panel.appendChild(truncNote);
    }
    if (summary.skipped > 0) {
      const skipNote = document.createElement('p');
      skipNote.textContent = summary.skipped + ' malformed packets skipped.';
      skipNote.className = 'summary-story';
      panel.appendChild(skipNote);
    }

    // Top talkers.
    const talkers = summary.topTalkers || [];
    if (talkers.length > 0) {
      const talkSection = document.createElement('div');
      talkSection.className = 'summary-talkers';

      const talkHdr = document.createElement('p');
      talkHdr.textContent = 'Top talkers';
      talkHdr.className = 'summary-talkers-title';
      talkSection.appendChild(talkHdr);

      talkers.slice(0, 5).forEach(function (t) {
        const row = document.createElement('div');
        row.className = 'summary-talker';
        const ipSpan = document.createElement('span');
        ipSpan.textContent = t.ip;
        const countSpan = document.createElement('span');
        countSpan.textContent = t.count + ' pkts';
        row.appendChild(ipSpan);
        row.appendChild(countSpan);
        talkSection.appendChild(row);
      });

      panel.appendChild(talkSection);
    }

    // Reveal panels.
    const resultPanel = document.getElementById('result-panel');
    if (resultPanel) resultPanel.hidden = false;
    panel.hidden = false;

    // Show the copy row.
    const copyRow = document.querySelector('.copy-row');
    if (copyRow) copyRow.hidden = false;
  }

  // ─── showFindings (8.7) ───────────────────────────────────────────────────────

  // Convert camelCase type name to spaced words: 'PortScan' → 'Port Scan'.
  function _typeToLabel(type) {
    return type.replace(/([A-Z])/g, ' $1').trim();
  }

  function showFindings(findings) {
    const list = document.getElementById('findings-list');
    if (!list) return;

    // Caption: quiet message if no findings, default hint otherwise.
    if (!findings || findings.length === 0) {
      setBoardCaption('No zones lit. The spirits are quiet.');
    } else {
      setBoardCaption('Zones light up where the analyzer found something.');
    }

    // Clear previous content.
    while (list.firstChild) list.removeChild(list.firstChild);

    // Peaceful capture — no findings.
    if (!findings || findings.length === 0) {
      const p = document.createElement('p');
      p.textContent = generatePeacefulStory(state.summary);
      p.className = 'peaceful-story';
      list.appendChild(p);
      list.hidden = false;
      return;
    }

    let zoneActiveCount = 0;
    findings.forEach(function (finding) {
      const narratives = generateFindingStory(finding);

      const card = document.createElement('div');
      card.className = 'finding finding-card finding-card--' + (finding.severity || 'medium');
      const title = document.createElement('h3');
      title.textContent = _typeToLabel(finding.type || 'Unknown');
      card.appendChild(title);

      const badge = document.createElement('span');
      badge.className = 'severity-badge';
      badge.textContent = finding.severity || '';
      card.appendChild(badge);

      const storyP = document.createElement('p');
      storyP.className = 'finding-story';
      storyP.textContent = narratives.story;
      card.appendChild(storyP);

      const explP = document.createElement('p');
      explP.className = 'finding-explanation';
      const explLabel = document.createElement('span');
      explLabel.className = 'finding-explanation-label';
      explLabel.textContent = 'What really happened';
      explP.appendChild(explLabel);
      explP.appendChild(document.createTextNode(narratives.explanation));
      card.appendChild(explP);

      const tipP = document.createElement('p');
      tipP.className = 'finding-tip';
      const tipLabel = document.createElement('span');
      tipLabel.className = 'finding-tip-label';
      tipLabel.textContent = "Defender's tip";
      tipP.appendChild(tipLabel);
      tipP.appendChild(document.createTextNode(narratives.tip));
      card.appendChild(tipP);

      list.appendChild(card);

      // Highlight the matching board zone with staggered fade-in.
      const zoneName = FINDING_ZONES[finding.type];
      if (zoneName) {
        const zoneEl = document.querySelector('[data-zone="' + zoneName + '"]');
        if (zoneEl && !zoneEl.classList.contains('board-zone--active')) {
          zoneEl.style.transitionDelay = (zoneActiveCount * 150) + 'ms';
          zoneEl.classList.add('board-zone--active');
          zoneActiveCount++;
        }
      }
    });

    list.hidden = false;
  }

  // ─── _tensionComplete (8.5) ───────────────────────────────────────────────────

  function _tensionComplete() {
    if (state.phase !== 'summoning') return;

    // Stop and disconnect drone nodes now that analysis is displayed.
    if (state.droneHandle) {
      state.droneHandle.stop();
      state.droneHandle = null;
    }
    // Null out the module-level live handle too so stopAll() won't double-stop.
    _liveDroneHandle = null;

    sessionStatus = 'done';
    setPhase('calm');
    document.body.classList.add('parchment-mode');
    showSummary(state.summary, generateSummaryStory(state.summary));

    // If no high-severity findings exist, reveal medium (or no) findings now.
    // High-severity findings are revealed only via the strike.
    if (!state.strikeArmed) {
      showFindings(state.findings);
    }
  }

  // ─── _triggerStrike (8.9) ─────────────────────────────────────────────────────

  function _triggerStrike() {
    if (state.strikeFired) return;
    state.strikeFired = true;
    sessionStatus = 'done';

    if (state.strikeTimer !== null) {
      clearTimeout(state.strikeTimer);
      state.strikeTimer = null;
    }

    setPhase('strike');

    // playStrike handles the dead-air gap then calls onImpact ~550 ms later.
    // All visuals and state changes that should feel simultaneous with the
    // audio hit are deferred into the onImpact callback.
    playStrike(function onImpact() {
      triggerFlash();
      setPlanchetteZone('critical');

      setTimeout(function () {
        showFindings(state.findings);
      }, 300);

      // Show the reveal arrow 500 ms after the ~120 ms flash ends (~620 ms total).
      _revealShowTimer = setTimeout(showRevealArrow, 620);
    });
  }

  // ─── Reveal arrow ─────────────────────────────────────────────────────────────
  //
  // A fixed bottom-centre button shown 500 ms after the strike flash ends.
  // Click → smooth rAF scroll: spirit board (~2.5 s) → pause 1.5 s → findings
  // (~2.5 s). Cancelled by wheel / touch / keydown. Hides when findings scroll
  // into view. Respects prefers-reduced-motion by jumping straight to findings.
  //
  // Guard: programmatic scrolls set _revealScrolling = true so the mid-scroll
  // IntersectionObserver (pointerNearInput) cannot re-trigger the strike.

  /** @type {boolean} — true while our rAF scroll is running */
  var _revealScrolling = false;

  /** @type {number|null} — rAF handle so we can cancel the animation */
  var _revealRafId = null;

  /** @type {function|null} — stored cancel callback so user events can abort */
  var _revealCancelFn = null;

  /** @type {IntersectionObserver|null} — hides arrow when findings enter viewport */
  var _revealObserver = null;

  /** @type {number|null} — setTimeout id for the 500 ms fade-in delay */
  var _revealShowTimer = null;

  /**
   * showRevealArrow()
   * Called 500 ms after the strike flash ends. Fades the button in.
   */
  function showRevealArrow() {
    const btn = document.getElementById('reveal-arrow');
    if (!btn) return;
    btn.hidden = false;
    // rAF ensures the hidden=false paint happens before we add the visible class.
    requestAnimationFrame(function () {
      btn.classList.add('reveal-arrow--visible');
    });

    // Hide automatically when #findings-list scrolls into the viewport.
    const findingsEl = document.getElementById('findings-list');
    if (findingsEl && window.IntersectionObserver) {
      _revealObserver = new IntersectionObserver(function (entries) {
        entries.forEach(function (entry) {
          if (entry.isIntersecting) {
            _hideRevealArrow();
          }
        });
      }, { threshold: 0.15 });
      _revealObserver.observe(findingsEl);
    }
  }

  /**
   * hideRevealArrow()
   * Fades the button out and cleans up observers/timers.
   */
  function _hideRevealArrow() {
    const btn = document.getElementById('reveal-arrow');
    if (btn) btn.classList.remove('reveal-arrow--visible');

    if (_revealObserver) {
      _revealObserver.disconnect();
      _revealObserver = null;
    }
    if (_revealShowTimer !== null) {
      clearTimeout(_revealShowTimer);
      _revealShowTimer = null;
    }
  }

  /**
   * resetRevealArrow()
   * Full reset: cancel any in-flight scroll, hide the button, clear all state.
   * Called by reset() when a new capture is loaded.
   */
  function resetRevealArrow() {
    _cancelRevealScroll();
    _hideRevealArrow();

    const btn = document.getElementById('reveal-arrow');
    if (btn) {
      btn.hidden = true;
      btn.classList.remove('reveal-arrow--visible');
    }
  }

  /**
   * _cancelRevealScroll()
   * Aborts a running rAF scroll and removes user-event listeners.
   */
  function _cancelRevealScroll() {
    _revealScrolling = false;
    if (_revealRafId !== null) {
      cancelAnimationFrame(_revealRafId);
      _revealRafId = null;
    }
    if (_revealCancelFn) {
      _revealCancelFn();
      _revealCancelFn = null;
    }
  }

  /**
   * _easedScroll(startY, targetY, durationMs, onDone)
   * Animate window.scrollY from startY to targetY over durationMs using an
   * ease-in-out cubic. Calls onDone when finished or cancelled. Returns a cancel
   * function.
   */
  function _easedScroll(startY, targetY, durationMs, onDone) {
    var startTime = null;
    var cancelled = false;

    function step(ts) {
      if (cancelled) return;
      if (startTime === null) startTime = ts;
      var elapsed = ts - startTime;
      var t = Math.min(elapsed / durationMs, 1);
      // Cubic ease-in-out
      var eased = t < 0.5 ? 4 * t * t * t : 1 - Math.pow(-2 * t + 2, 3) / 2;
      window.scrollTo(0, startY + (targetY - startY) * eased);
      if (t < 1) {
        _revealRafId = requestAnimationFrame(step);
      } else {
        _revealRafId = null;
        if (onDone) onDone();
      }
    }

    _revealRafId = requestAnimationFrame(step);

    return function cancel() {
      cancelled = true;
      if (_revealRafId !== null) {
        cancelAnimationFrame(_revealRafId);
        _revealRafId = null;
      }
    };
  }

  /**
   * onRevealArrowClick()
   * Handles the reveal arrow click.
   * - Reduced-motion: jump straight to #findings-list.
   * - Normal: board scroll (~2.5 s) → 1.5 s pause → findings scroll (~2.5 s).
   * Any wheel / touchstart / keydown cancels the animation.
   */
  function onRevealArrowClick() {
    _hideRevealArrow();

    const boardSection = document.querySelector('.board-section');
    const findingsEl = document.getElementById('findings-list');

    // Jump straight for reduced-motion preference.
    var prefersReduced = window.matchMedia &&
      window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    if (prefersReduced) {
      if (findingsEl) findingsEl.scrollIntoView({ behavior: 'auto', block: 'start' });
      return;
    }

    // Wire up cancellation on user input.
    function cancelHandler() {
      _cancelRevealScroll();
    }
    window.addEventListener('wheel', cancelHandler, { passive: true, once: true });
    window.addEventListener('touchstart', cancelHandler, { passive: true, once: true });
    window.addEventListener('keydown', cancelHandler, { once: true });

    // Store the cleanup so _cancelRevealScroll can remove listeners if JS triggers cancel.
    _revealCancelFn = function () {
      window.removeEventListener('wheel', cancelHandler);
      window.removeEventListener('touchstart', cancelHandler);
      window.removeEventListener('keydown', cancelHandler);
    };

    _revealScrolling = true;

    var startY = window.scrollY;
    var boardY = boardSection
      ? boardSection.getBoundingClientRect().top + window.scrollY - 24
      : startY;

    // Phase 1: scroll to spirit board over 2500 ms.
    _easedScroll(startY, boardY, 2500, function () {
      if (!_revealScrolling) return;
      // Phase 2: pause 1500 ms, then scroll to findings.
      _revealRafId = null; // paused
      var pauseTimer = setTimeout(function () {
        if (!_revealScrolling) return;
        var findingsY = findingsEl
          ? findingsEl.getBoundingClientRect().top + window.scrollY - 16
          : boardY;
        // Phase 3: scroll to findings over 2500 ms.
        _easedScroll(window.scrollY, findingsY, 2500, function () {
          _revealScrolling = false;
          if (_revealCancelFn) { _revealCancelFn(); _revealCancelFn = null; }
        });
      }, 1500);

      // Allow the pause timer to be cancelled too.
      var origCancel = _revealCancelFn;
      _revealCancelFn = function () {
        clearTimeout(pauseTimer);
        if (origCancel) origCancel();
      };
    });
  }

  // ─── summon (8.3) ─────────────────────────────────────────────────────────────

  function summon(arrayBuffer) {
    if (state.phase !== 'idle') return;

    if (!arrayBuffer) {
      showEmptyInputMessage();
      return;
    }

    // Initialise audio on this user gesture.
    initAudio();

    // Parse the pcap file.
    let parseResult;
    try {
      parseResult = parsePcap(arrayBuffer);
    } catch (err) {
      if (err && err.type === 'PCAPNG') {
        showPcapngMessage();
      } else {
        showErrorMessage('The spirits cannot parse this file\u2026');
      }
      return;
    }

    // Run analysis.
    state.packets = parseResult.packets;
    state.summary = buildSummary(state.packets, {
      skipped: parseResult.skipped,
      truncated: parseResult.truncated
    });
    state.findings = runDetectors(state.packets);

    state.strikeArmed = state.findings.some(function (f) { return f.severity === 'high'; });
    state.strikeFired = false;
    state.strikeTimer = null;

    sessionStatus = 'running';
    setPhase('summoning');

    // Walk the planchette through the first four zones.
    const walkZones = ['recon', 'dns', 'cleartext', 'lateral'];
    const stepMs = 600;
    walkZones.forEach(function (zone, i) {
      setTimeout(function () { setPlanchetteZone(zone); }, i * stepMs);
    });

    // Rising drone for ~3 s.
    state.droneHandle = playDrone(3);

    // Transition to calm after 3 s.
    setTimeout(_tensionComplete, 3000);
  }

  // ─── copySummary alias already defined above ──────────────────────────────────

  // ─── reset (8.10) ─────────────────────────────────────────────────────────────

  function reset() {
    if (state.strikeTimer !== null) {
      clearTimeout(state.strikeTimer);
    }
    if (state._pcapngTimer !== null) {
      clearTimeout(state._pcapngTimer);
      state._pcapngTimer = null;
    }
    if (state._errorTimer !== null) {
      clearTimeout(state._errorTimer);
      state._errorTimer = null;
    }
    stopAll();

    // Reset the reveal arrow and any in-flight scroll.
    resetRevealArrow();

    // Reset state.
    state.phase = 'idle';
    sessionStatus = 'idle';
    state.packets = null;
    state.summary = null;
    state.findings = [];
    state.droneHandle = null;
    state.strikeArmed = false;
    state.strikeTimer = null;
    state.strikeFired = false;
    state._pendingBuffer = null;
    state._pcapngTimer = null;
    state._errorTimer = null;

    document.body.dataset.phase = 'idle';
    document.body.classList.remove('parchment-mode');
    document.body.classList.remove('strike-flash', 'strike-shake');

    // Hide result panels.
    const toHide = ['result-panel', 'summary-panel', 'findings-list',
      'pcapng-msg', 'error-msg', 'hidden-finding', 'empty-input-msg'];
    toHide.forEach(function (id) {
      const el = document.getElementById(id);
      if (el) el.hidden = true;
    });

    // Hide the copy row.
    const copyRow = document.querySelector('.copy-row');
    if (copyRow) copyRow.hidden = true;

    // Clear dynamic content.
    const findingsList = document.getElementById('findings-list');
    if (findingsList) {
      while (findingsList.firstChild) findingsList.removeChild(findingsList.firstChild);
    }
    const summaryPanel = document.getElementById('summary-panel');
    if (summaryPanel) {
      while (summaryPanel.firstChild) summaryPanel.removeChild(summaryPanel.firstChild);
    }

    // Remove active highlights from all board zones.
    const zones = document.querySelectorAll('[data-zone]');
    zones.forEach(function (z) {
      z.classList.remove('board-zone--active');
      z.style.transitionDelay = '';
    });
    setBoardCaption('Zones light up where the analyzer found something.');

    // Move planchette back to starting position.
    setPlanchetteZone('recon');

    // Allow the same file to be re-selected.
    const fileInput = document.getElementById('file-input');
    if (fileInput) fileInput.value = '';

    // Hide copy confirmation.
    const copyConfirm = document.getElementById('copy-confirm');
    if (copyConfirm) copyConfirm.hidden = true;

    // Reset drop-zone label to default text.
    _resetDropZoneLabel();
  }

  // ─── Drop-zone label helper ────────────────────────────────────────────────────

  function _resetDropZoneLabel() {
    // Restore the default label text. The file input is a sibling of the label
    // (not a child), so we can freely replace label children without affecting it.
    const dropLabel = document.querySelector('.drop-zone__label');
    if (!dropLabel) return;

    while (dropLabel.firstChild) dropLabel.removeChild(dropLabel.firstChild);

    dropLabel.appendChild(document.createTextNode('Drop your '));

    const extSpan = document.createElement('span');
    extSpan.className = 'drop-zone__ext';
    extSpan.textContent = '.pcap';
    dropLabel.appendChild(extSpan);

    dropLabel.appendChild(document.createTextNode(' file here, or '));

    const linkSpan = document.createElement('span');
    linkSpan.className = 'drop-zone__link';
    linkSpan.textContent = 'browse\u2026';
    dropLabel.appendChild(linkSpan);
  }

  // ─── _startSession — single entry point for every new run ────────────────────
  //
  // Handles reset, audio resume, and summon in one place.
  // Both "New séance" (via the summon button) and sample buttons call this.
  // Guarantees: reset fires before any audio node is created, the context is
  // resumed *after* suspend() has had time to settle, and the drone is started
  // exactly once per session.

  function _startSession(buffer) {
    // Always reset first so stopAll()'s suspend() is issued before we try to resume.
    reset();

    // Resume the AudioContext after a short delay to let the async suspend settle,
    // then start the hum and run the analysis inside the callback.
    function _go() {
      // initAudio resumes a suspended context (or creates it on first call).
      initAudio();
      state._pendingBuffer = buffer;
      summon(buffer);
    }

    // If the context is in the process of suspending, wait one tick so the
    // browser has a chance to settle the promise before we call resume().
    if (typeof AudioContext !== 'undefined' || typeof webkitAudioContext !== 'undefined') {
      setTimeout(_go, 50);
    } else {
      _go();
    }
  }

  // ─── loadSampleCapture (8.11) ─────────────────────────────────────────────────

  function loadSampleCapture(name, buffer) {
    // Ignore clicks while an analysis is actively running.
    if (sessionStatus === 'running') return;

    // Show the sample name in the drop-zone label before the reset wipes it,
    // then re-apply after reset (reset calls _resetDropZoneLabel internally,
    // so we apply the label inside _startSession's _go via a queued callback).
    function _applyLabel() {
      const dropLabel = document.querySelector('.drop-zone__label');
      if (!dropLabel) return;
      // The file input is a sibling of the label, so clearing label children
      // is safe — the input stays in the DOM and the click handler still works.
      while (dropLabel.firstChild) dropLabel.removeChild(dropLabel.firstChild);

      const nameSpan = document.createElement('span');
      nameSpan.textContent = name + ' loaded';
      dropLabel.appendChild(nameSpan);

      try {
        const parsed = parsePcap(buffer);
        const countSpan = document.createElement('span');
        countSpan.textContent = ' (' + parsed.packets.length + ' packets)';
        dropLabel.appendChild(countSpan);
      } catch (_) { }
    }

    // _startSession calls reset() synchronously, which calls _resetDropZoneLabel.
    // Schedule the label update to run after reset() completes.
    _startSession(buffer);
    // Apply label after the reset's _resetDropZoneLabel has run (same tick is fine
    // since reset is synchronous and _startSession defers _go by 50 ms).
    _applyLabel();
  }

  // ─── File-load helpers (8.2) ──────────────────────────────────────────────────

  const MAX_FILE_SIZE = 5 * 1024 * 1024; // 5 MB

  function _readFileAsBuffer(file) {
    if (file.size > MAX_FILE_SIZE) {
      showErrorMessage('The spirits are overwhelmed\u2026 Please use a file under 5\u00a0MB.');
      return;
    }
    // If a previous analysis is running, reset before loading a new file.
    if (state.phase !== 'idle') {
      reset();
    }
    const reader = new FileReader();
    reader.onload = function (e) {
      state._pendingBuffer = e.target.result;
      summon(e.target.result);
    };
    reader.onerror = function () {
      showErrorMessage('The ether rejects this offering\u2026 The file could not be read.');
    };
    reader.readAsArrayBuffer(file);
  }

  // ─── DOMContentLoaded — wire all events ──────────────────────────────────────

  document.addEventListener('DOMContentLoaded', function () {

    // Set initial planchette position (recon zone) so it's not stuck at 0,0.
    setPlanchetteZone('recon');

    // ── File input (8.2) ────────────────────────────────────────────────────────
    const fileInput = document.getElementById('file-input');
    if (fileInput) {
      fileInput.addEventListener('change', function () {
        const file = fileInput.files && fileInput.files[0];
        if (!file) return;
        _readFileAsBuffer(file);
        // Reset value so selecting the same file again fires change.
        fileInput.value = '';
      });
    }

    // ── Explicit Browse click handler ────────────────────────────────────────────
    // Wire this once at startup so it always works regardless of label rebuilds.
    // The click must be synchronous inside a user-gesture handler.
    const dropZoneEl = document.getElementById('drop-zone');
    if (dropZoneEl && fileInput) {
      dropZoneEl.addEventListener('click', function (e) {
        // Don't double-open if the user clicked directly on the hidden input.
        if (e.target === fileInput) return;
        fileInput.click();
      });
    }

    // ── Drag-and-drop on drop-zone (8.2) ────────────────────────────────────────
    const dropZone = document.getElementById('drop-zone');
    if (dropZone) {
      dropZone.addEventListener('dragenter', function (e) {
        e.preventDefault();
        dropZone.classList.add('drag-over');
      });
      dropZone.addEventListener('dragover', function (e) {
        e.preventDefault();
        dropZone.classList.add('drag-over');
      });
      dropZone.addEventListener('dragleave', function () {
        dropZone.classList.remove('drag-over');
      });
      dropZone.addEventListener('drop', function (e) {
        e.preventDefault();
        dropZone.classList.remove('drag-over');
        const file = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0];
        if (!file) return;
        _readFileAsBuffer(file);
      });

      // Keyboard activation: Enter or Space → trigger file input click (8.2).
      dropZone.addEventListener('keydown', function (e) {
        if (e.key === 'Enter' || e.key === ' ') {
          e.preventDefault();
          const fi = document.getElementById('file-input');
          if (fi) fi.click();
        }
      });

      // Pointer near drop zone triggers strike when in calm phase.
      dropZone.addEventListener('pointermove', pointerNearInput);
    }

    // ── Summon button ────────────────────────────────────────────────────────────
    const summonBtn = document.getElementById('summon-btn');
    if (summonBtn) {
      summonBtn.addEventListener('click', function () {
        initAudio();
        if (state._pendingBuffer) {
          summon(state._pendingBuffer);
        } else {
          showEmptyInputMessage();
        }
      });
    }

    // ── Copy Summary button ───────────────────────────────────────────────────────
    const copySummaryBtn = document.getElementById('copy-summary-btn');
    if (copySummaryBtn) {
      copySummaryBtn.addEventListener('click', copySummary);
    }

    // ── Reset button ──────────────────────────────────────────────────────────────
    const resetBtn = document.getElementById('reset-btn');
    if (resetBtn) {
      resetBtn.addEventListener('click', reset);
    }

    // ── Mute toggle ───────────────────────────────────────────────────────────────
    const muteBtn = document.getElementById('mute-btn');
    if (muteBtn) {
      muteBtn.addEventListener('click', function () {
        const isMuted = muteBtn.getAttribute('aria-pressed') === 'true';
        setMute(!isMuted);
        muteBtn.textContent = isMuted ? '🔊 Mute' : '🔇 Unmute';
        muteBtn.setAttribute('aria-pressed', String(!isMuted));
        muteBtn.setAttribute('aria-label', isMuted ? 'Mute audio' : 'Unmute audio');
      });
    }

    // ── Reveal arrow ──────────────────────────────────────────────────────────────
    const revealArrow = document.getElementById('reveal-arrow');
    if (revealArrow) {
      revealArrow.addEventListener('click', onRevealArrowClick);
    }

    // ── Sample capture buttons (8.11) ─────────────────────────────────────────────
    const sampleQuiet = document.getElementById('sample-quiet');
    if (sampleQuiet) {
      sampleQuiet.addEventListener('click', function () {
        loadSampleCapture('The Quiet House', generateQuietHouseCapture());
      });
    }

    const sampleKnocking = document.getElementById('sample-knocking');
    if (sampleKnocking) {
      sampleKnocking.addEventListener('click', function () {
        loadSampleCapture('The Knocking Visitor', generateKnockingVisitorCapture());
      });
    }

    const sampleWhispering = document.getElementById('sample-whispering');
    if (sampleWhispering) {
      sampleWhispering.addEventListener('click', function () {
        loadSampleCapture('The Whispering Wire', generateWhisperingWireCapture());
      });
    }

  });

// ─── drawBoardLetters ─────────────────────────────────────────────────────────
// Populates #board-letters-am, #board-letters-nz, and #board-numbers inside
// the board SVG (viewBox 0 0 680 440).  Runs once after fonts load.
//
// Arc geometry (680×440 coordinate system, "clock" convention):
//   angle 0° = top of circle, positive angles go clockwise.
//   x = cx + r*sin(angle),  y = cy - r*cos(angle)
//   Each letter is rotated by +angle° so its baseline is tangent to the arc.
//
// Arc 1 (A-M, 13 letters): center (340,480), r=360
//   angle_i = -38 + i*(76/12)  → A at −38° (left), G at 0° (top), M at +38° (right)
//
// Arc 2 (N-Z, 13 letters): center (340,480), r=322
//   angle_i = -36 + i*6        → N at −36° (left), Z at +36° (right)
//
// Numbers (1-9,0): straight row y=238, x evenly spaced 190→490.

(function () {
  'use strict';

  var FONT_FAMILY = "'IM Fell English', Georgia, serif";
  var FILL        = '#cdb98a';   // muted parchment, engraved look
  var OPACITY     = '0.82';
  var STROKE      = '#1a1108';
  var STROKE_W    = '2.0';
  var FONT_SIZE   = 22;   // viewBox units

  // Arc 1: A-M
  var AM_CX = 340, AM_CY = 480, AM_R = 360;
  // Arc 2: N-Z (same center)
  var NZ_CX = 340, NZ_CY = 480, NZ_R = 322;

  // Number row
  var NUM_Y      = 238;
  var NUM_X_START = 190;
  var NUM_X_END   = 490;
  var NUM_SIZE    = 21;
  var NUM_CHARS   = ['1','2','3','4','5','6','7','8','9','0'];

  function degToRad(d) { return d * Math.PI / 180; }

  /**
   * Place letters along a circular arc using the "clock" convention:
   *   x = cx + r*sin(angleDeg),  y = cy - r*cos(angleDeg)
   * Each letter is rotated by angleDeg so its baseline is tangent.
   * @param {SVGGElement} group
   * @param {string[]}   letters
   * @param {number}     cx, cy, r   — arc circle centre and radius (viewBox units)
   * @param {number}     startAngle  — angle of first letter (degrees)
   * @param {number}     step        — angular step between letters (degrees)
   * @param {number}     fontSize
   */
  function drawArc(group, letters, cx, cy, r, startAngle, step, fontSize) {
    while (group.firstChild) group.removeChild(group.firstChild);

    var ns = 'http://www.w3.org/2000/svg';

    for (var i = 0; i < letters.length; i++) {
      var angleDeg = startAngle + i * step;
      var rad = degToRad(angleDeg);

      // Position on arc (clock convention: 0° = top, clockwise positive)
      var px = cx + r * Math.sin(rad);
      var py = cy - r * Math.cos(rad);

      // Rotation: letter baseline is tangent to the arc — same as angleDeg
      var rot = angleDeg;

      var el = document.createElementNS(ns, 'text');
      el.setAttribute('x', '0');
      el.setAttribute('y', '0');
      el.setAttribute('text-anchor', 'middle');
      el.setAttribute('dominant-baseline', 'auto');
      el.setAttribute('font-family', FONT_FAMILY);
      el.setAttribute('font-size', String(fontSize));
      el.setAttribute('font-weight', 'bold');
      el.setAttribute('fill', FILL);
      el.setAttribute('opacity', OPACITY);
      el.setAttribute('paint-order', 'stroke');
      el.setAttribute('stroke', STROKE);
      el.setAttribute('stroke-width', STROKE_W);
      el.setAttribute('stroke-linejoin', 'round');
      el.setAttribute('transform',
        'translate(' + px.toFixed(2) + ',' + py.toFixed(2) + ') rotate(' + rot.toFixed(2) + ')');
      el.textContent = letters[i];
      group.appendChild(el);
    }
  }

  /**
   * Draw the numbers row as evenly spaced individual <text> elements.
   */
  function drawNumbers(group) {
    while (group.firstChild) group.removeChild(group.firstChild);

    var ns = 'http://www.w3.org/2000/svg';
    var n  = NUM_CHARS.length;
    var xStep = (NUM_X_END - NUM_X_START) / (n - 1);

    for (var i = 0; i < n; i++) {
      var el = document.createElementNS(ns, 'text');
      var x  = NUM_X_START + i * xStep;
      el.setAttribute('x', x.toFixed(1));
      el.setAttribute('y', String(NUM_Y));
      el.setAttribute('text-anchor', 'middle');
      el.setAttribute('font-family', FONT_FAMILY);
      el.setAttribute('font-size', String(NUM_SIZE));
      el.setAttribute('font-weight', 'bold');
      el.setAttribute('fill', FILL);
      el.setAttribute('opacity', '0.75');
      el.setAttribute('paint-order', 'stroke');
      el.setAttribute('stroke', STROKE);
      el.setAttribute('stroke-width', '1.8');
      el.setAttribute('stroke-linejoin', 'round');
      el.textContent = NUM_CHARS[i];
      group.appendChild(el);
    }
  }

  function drawAll() {
    var gAM  = document.getElementById('board-letters-am');
    var gNZ  = document.getElementById('board-letters-nz');
    var gNum = document.getElementById('board-numbers');
    if (!gAM || !gNZ || !gNum) return;

    var lettersAM = 'ABCDEFGHIJKLM'.split('');
    var lettersNZ = 'NOPQRSTUVWXYZ'.split('');

    // A-M: start = -38°, step = 76/12 ≈ 6.333° per letter
    drawArc(gAM, lettersAM, AM_CX, AM_CY, AM_R, -38, 76 / 12, FONT_SIZE);
    // N-Z: start = -36°, step = 6° per letter
    drawArc(gNZ, lettersNZ, NZ_CX, NZ_CY, NZ_R, -36, 6, FONT_SIZE);
    drawNumbers(gNum);
  }

  // Run after DOM + fonts are ready.
  function init() {
    if (document.fonts && document.fonts.ready) {
      document.fonts.ready.then(drawAll);
    } else {
      setTimeout(drawAll, 400);
    }
    // No resize handler needed — SVG viewBox is fixed; browser scales it.
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }

}());
