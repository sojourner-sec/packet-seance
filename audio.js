// =============================================================================
// audio.js — Web Audio synthesizer and mute control
// All functions are plain globals. No ES module syntax.
// All audio functions are no-ops when audioDisabled is true or _audioContext is null.
// =============================================================================

// --- Module-level vars -------------------------------------------------------

/** @type {AudioContext|null} */
var _audioContext = null;

/** @type {GainNode|null} */
var _masterGain = null;

var audioDisabled = false;

/** Tracks the current drone so stopAll() can fade it out. @type {{stop:function}|null} */
var _liveDroneHandle = null;


// --- initAudio ---------------------------------------------------------------

/**
 * initAudio()
 * Creates the AudioContext and master gain node on the first call after a user
 * gesture.  On subsequent calls it resumes a suspended context if one exists.
 * Safe to call multiple times.
 */
function initAudio() {
  // Resume a suspended context (e.g. after stopAll() / reset()).
  if (_audioContext && _audioContext.state === 'suspended') {
    _audioContext.resume().catch(function () {});
    return;
  }

  if (_audioContext || audioDisabled) return;

  try {
    var Ctx = window.AudioContext || window.webkitAudioContext;
    if (!Ctx) { audioDisabled = true; return; }
    _audioContext = new Ctx();
    _masterGain = _audioContext.createGain();
    _masterGain.gain.value = 1;
    _masterGain.connect(_audioContext.destination);
  } catch (_) {
    audioDisabled = true;
  }
}


// --- playDrone ---------------------------------------------------------------

/**
 * playDrone(durationSeconds)
 * Plays a rising sub-bass rumble: two oscillators through a lowpass filter,
 * ramping from silence to 0.6 gain over durationSeconds.
 * Returns a handle with a stop() method for a graceful fade-out.
 *
 * @param {number} durationSeconds
 * @returns {{ stop: function }}
 */
function playDrone(durationSeconds) {
  if (audioDisabled || !_audioContext) return { stop: function () {} };

  var ctx = _audioContext;
  var now = ctx.currentTime;

  // Two oscillators for a muffled sub-bass rumble.
  var osc1 = ctx.createOscillator();
  osc1.type = 'sine';
  osc1.frequency.value = 40;

  var osc2 = ctx.createOscillator();
  osc2.type = 'sawtooth';
  osc2.frequency.value = 60;

  // Lowpass filter for muffled character.
  var filter = ctx.createBiquadFilter();
  filter.type = 'lowpass';
  filter.frequency.value = 200;
  filter.Q.value = 5;

  // Gain: ramp from 0 to 0.6 over durationSeconds.
  var gain = ctx.createGain();
  gain.gain.setValueAtTime(0, now);
  gain.gain.linearRampToValueAtTime(0.6, now + durationSeconds);

  osc1.connect(filter);
  osc2.connect(filter);
  filter.connect(gain);
  gain.connect(_masterGain);

  osc1.start(now);
  osc2.start(now);

  var handle = {
    stop: function () {
      var t = _audioContext ? _audioContext.currentTime : 0;
      gain.gain.setValueAtTime(gain.gain.value, t);
      gain.gain.linearRampToValueAtTime(0.0001, t + 0.3);
      setTimeout(function () {
        try { osc1.stop(); } catch (_) {}
        try { osc2.stop(); } catch (_) {}
        try { gain.disconnect(); } catch (_) {}
        try { filter.disconnect(); } catch (_) {}
      }, 350);
    }
  };

  _liveDroneHandle = handle;
  return handle;
}


// --- playStrike --------------------------------------------------------------

/**
 * playStrike(onImpact)
 * Three-phase strike stinger designed to be genuinely startling.
 *
 * Phase 1 — Dead air (0–0.55 s):
 *   Fades the ambient drone to near-silence so the user relaxes.
 *
 * Phase 2 — Impact (at 0.55 s, ~1.5 s long):
 *   • Broadband noise burst through a highpass filter (attack transient).
 *   • Sub-thud: sine pitching down from 90 Hz → 35 Hz.
 *   • Dissonant cluster: tritone (Bb + E5) + minor-second (C6 + Db6),
 *     all sawtooth, quick exponential decay.
 *   • Short synthetic reverb tail via a convolver with a noise IR.
 *   • Everything routed through a DynamicsCompressor → hard capped gain
 *     node before the master, so it never clips.
 *
 * The `onImpact` callback fires at the moment of impact (Phase 2 start)
 * so the visual flash can be tightly synced.
 *
 * Respects the existing mute control via _masterGain.
 *
 * @param {function} [onImpact] — called right when the stinger hits
 */
function playStrike(onImpact) {
  if (audioDisabled || !_audioContext) {
    if (onImpact) onImpact();
    return;
  }

  var ctx = _audioContext;
  var deadAirSec = 0.55; // duration of the quiet gap before impact

  // ── Phase 1: fade drone to near-silence ───────────────────────────────────
  if (_liveDroneHandle) {
    _liveDroneHandle.stop(); // existing stop fades over 0.3 s
    _liveDroneHandle = null;
  }

  // ── Shared compressor + hard-cap gain (impact bus) ────────────────────────
  var compressor = ctx.createDynamicsCompressor();
  compressor.threshold.value = -18;
  compressor.knee.value      = 6;
  compressor.ratio.value     = 12;
  compressor.attack.value    = 0.001;
  compressor.release.value   = 0.25;

  var capGain = ctx.createGain();
  capGain.gain.value = 0.72; // hard volume ceiling — never clips master

  compressor.connect(capGain);
  capGain.connect(_masterGain);

  // ── Phase 2: schedule everything at deadAirSec ────────────────────────────
  var t0 = ctx.currentTime + deadAirSec;

  // — 2a: Broadband noise burst (0.35 s) through a highpass ——————————————————
  var bufSize = Math.ceil(ctx.sampleRate * 0.35);
  var noiseBuf = ctx.createBuffer(1, bufSize, ctx.sampleRate);
  var noiseData = noiseBuf.getChannelData(0);
  for (var i = 0; i < bufSize; i++) {
    noiseData[i] = Math.random() * 2 - 1;
  }
  var noiseSource = ctx.createBufferSource();
  noiseSource.buffer = noiseBuf;

  var hpFilter = ctx.createBiquadFilter();
  hpFilter.type = 'highpass';
  hpFilter.frequency.value = 2200;
  hpFilter.Q.value = 0.7;

  var noiseGain = ctx.createGain();
  noiseGain.gain.setValueAtTime(0, t0);
  noiseGain.gain.linearRampToValueAtTime(1.0, t0 + 0.003);  // near-instant attack
  noiseGain.gain.exponentialRampToValueAtTime(0.0001, t0 + 0.35);

  noiseSource.connect(hpFilter);
  hpFilter.connect(noiseGain);
  noiseGain.connect(compressor);
  noiseSource.start(t0);

  // — 2b: Sub-thud: sine dropping 90 → 35 Hz over 0.7 s ————————————————————
  var subOsc = ctx.createOscillator();
  subOsc.type = 'sine';
  subOsc.frequency.setValueAtTime(90, t0);
  subOsc.frequency.exponentialRampToValueAtTime(35, t0 + 0.7);

  var subGain = ctx.createGain();
  subGain.gain.setValueAtTime(0, t0);
  subGain.gain.linearRampToValueAtTime(1.1, t0 + 0.008);  // hard thump
  subGain.gain.exponentialRampToValueAtTime(0.0001, t0 + 0.75);

  subOsc.connect(subGain);
  subGain.connect(compressor);
  subOsc.start(t0);
  subOsc.stop(t0 + 0.8);

  // — 2c: Dissonant cluster ——————————————————————————————————————————————————
  //   Tritone pair: Bb4 (466 Hz) + E5 (659 Hz)
  //   Minor-second pair: C6 (1047 Hz) + Db6 (1109 Hz)
  var clusterFreqs = [466, 659, 1047, 1109];
  var clusterGain = ctx.createGain();
  clusterGain.gain.setValueAtTime(0, t0);
  clusterGain.gain.linearRampToValueAtTime(0.55, t0 + 0.004);
  clusterGain.gain.exponentialRampToValueAtTime(0.0001, t0 + 0.5);
  clusterGain.connect(compressor);

  clusterFreqs.forEach(function (freq) {
    var o = ctx.createOscillator();
    o.type = 'sawtooth';
    o.frequency.value = freq;
    o.connect(clusterGain);
    o.start(t0);
    o.stop(t0 + 0.55);
  });

  // — 2d: Synthetic reverb tail via noise IR convolver ———————————————————————
  var irLen = Math.ceil(ctx.sampleRate * 0.9); // 0.9 s tail
  var irBuf = ctx.createBuffer(2, irLen, ctx.sampleRate);
  for (var ch = 0; ch < 2; ch++) {
    var irData = irBuf.getChannelData(ch);
    for (var j = 0; j < irLen; j++) {
      // Exponentially decaying noise — classic fake room IR
      irData[j] = (Math.random() * 2 - 1) * Math.exp(-j / (ctx.sampleRate * 0.18));
    }
  }
  var convolver = ctx.createConvolver();
  convolver.buffer = irBuf;

  var reverbGain = ctx.createGain();
  reverbGain.gain.value = 0.35;

  // Tap the sub+cluster mix into the reverb
  subGain.connect(convolver);
  clusterGain.connect(convolver);
  convolver.connect(reverbGain);
  reverbGain.connect(compressor);

  // ── Fire the visual callback exactly at impact ────────────────────────────
  var delayMs = deadAirSec * 1000;
  setTimeout(function () {
    if (onImpact) onImpact();
  }, delayMs);
}

// --- playSting (kept for backwards compatibility) ----------------------------

/**
 * playSting()
 * Legacy wrapper — calls playStrike() with no callback.
 * Kept so any external callers don't break.
 */
function playSting() {
  playStrike(null);
}


// --- stopAll -----------------------------------------------------------------

/**
 * stopAll()
 * Fades out and stops the live drone, then suspends the AudioContext to silence
 * everything instantly.  Called by reset() in app.js.
 */
function stopAll() {
  if (_liveDroneHandle) {
    _liveDroneHandle.stop();
    _liveDroneHandle = null;
  }
  // Suspend the context to silence everything instantly.
  if (_audioContext && _audioContext.state === 'running') {
    _audioContext.suspend().catch(function () {});
  }
}


// --- setMute -----------------------------------------------------------------

/**
 * setMute(muted)
 * Silences or restores the master gain node.
 * No-op when _masterGain is not yet initialised.
 *
 * @param {boolean} muted
 */
function setMute(muted) {
  if (!_masterGain) return;
  _masterGain.gain.value = muted ? 0 : 1;
}
