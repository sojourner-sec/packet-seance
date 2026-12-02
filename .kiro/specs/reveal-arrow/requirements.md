# Requirements Document

## Introduction

The **Reveal Arrow** feature adds a fixed-position, circular scroll-guide button to Packet Séance. After the strike fires (the 250 ms color-inversion flash that reveals a critical finding), the arrow fades in and offers the user a guided, animated scroll: first to the spirit board so the highlighted zones are visible, then to the findings section. The arrow disappears once the findings section enters the viewport. Under `prefers-reduced-motion`, the animation is replaced with an instant scroll. The feature must not create any new path that re-fires the strike, and it must clean up completely when `reset()` is called. 
"WHEN the strike has fired, THEN a reveal arrow SHALL appear and scroll the user through the board to the findings."

## Glossary

- **Reveal_Arrow**: The circular, fixed-position button added by this feature. It carries a down-arrow (↓) glyph and aria-label "Reveal the findings".
- **Strike**: The sequence fired by `_triggerStrike()` in `app.js`: a 250 ms color-inversion flash, an audio sting, the planchette slam to the Critical Breach zone, and a 300 ms delay before `showFindings()` renders the finding cards.
- **Spirit_Board**: The DOM element `#spirit-board` on the page.
- **Findings_Section**: The DOM element `#findings-list` in `index.html`.
- **Programmatic_Scroll**: Any scroll driven by a `requestAnimationFrame` loop started by the Reveal Arrow feature, as distinct from native browser scroll triggered by the user.
- **strikeFired**: The boolean field on the global `state` object in `app.js`, set to `true` inside `_triggerStrike()` before any DOM updates and reset to `false` by `reset()`.
- **Reduced_Motion**: The CSS media feature `prefers-reduced-motion: reduce`, indicating the user has requested minimal animation at the OS level.
- **App**: The Packet Séance single-page application composed of `index.html`, `style.css`, `samples.js`, `pcap.js`, `detectors.js`, `story.js`, `audio.js`, and `app.js`.

## Requirements

### Requirement 1: Reveal Arrow Appearance

**User Story:** As a user who has just experienced the strike, I want a visible scroll prompt so that I can find the findings section without manually scrolling.

#### Acceptance Criteria

1. WHEN `strikeFired` transitions to `true`, THE Reveal_Arrow SHALL appear in the DOM with `hidden` removed and an opacity transition from 0 to 1 over 500 ms, beginning 750 ms after the strike fires (250 ms flash duration + 500 ms fade delay).
2. THE Reveal_Arrow SHALL be rendered as a fixed-position element centered horizontally at the bottom of the viewport, above the existing Reset button.
3. THE Reveal_Arrow SHALL be circular with a down-arrow (↓) glyph as its visible label.
4. THE Reveal_Arrow SHALL carry `aria-label="Reveal the findings"` and `type="button"`.
5. THE Reveal_Arrow SHALL apply a continuous CSS pulse animation while visible.
6. IF `strikeFired` is `false`, THEN THE Reveal_Arrow SHALL remain hidden and no fade-in timer SHALL be set.

### Requirement 2: Animated Guided Scroll

**User Story:** As a user clicking the Reveal Arrow, I want the page to scroll in two stages so that I first see the highlighted spirit board zones, then land on the findings.

#### Acceptance Criteria

1. WHEN the Reveal_Arrow is clicked, THE App SHALL hide the Reveal_Arrow immediately.
2. WHEN the Reveal_Arrow is clicked and `prefers-reduced-motion` does not match, THE App SHALL start a `requestAnimationFrame`-driven scroll to bring `#spirit-board` into view over approximately 2500 ms using an ease-in-out easing curve.
3. WHEN the Spirit_Board scroll phase completes, THE App SHALL pause for approximately 1500 ms before beginning the second scroll phase.
4. WHEN the Spirit_Board pause completes, THE App SHALL start a `requestAnimationFrame`-driven scroll to bring `#findings-list` into view over approximately 2500 ms using an ease-in-out easing curve.
5. THE App SHALL drive all Programmatic_Scroll via `requestAnimationFrame` loops; THE App SHALL NOT set `scroll-behavior: smooth` on any element to accomplish this scroll.

### Requirement 3: Reduced Motion Behaviour

**User Story:** As a user who has enabled reduced motion at the OS level, I want the app to respect that preference so that the animated scroll does not trigger discomfort.

#### Acceptance Criteria

1. WHEN the Reveal_Arrow is clicked and `prefers-reduced-motion: reduce` matches, THE App SHALL scroll instantly to `#findings-list` using `scrollIntoView` or equivalent without starting any `requestAnimationFrame` loop.
2. WHILE `prefers-reduced-motion: reduce` matches, THE App SHALL NOT start a `requestAnimationFrame` scroll loop for any guided scroll initiated by the Reveal_Arrow.

### Requirement 4: Scroll Cancellation

**User Story:** As a user who starts scrolling manually while the guided scroll is running, I want it to stop immediately so that my own scroll takes over without interference.

#### Acceptance Criteria

1. WHILE Programmatic_Scroll is active, WHEN the user generates a `wheel` event, THE App SHALL cancel the active `requestAnimationFrame` loop within one animation frame.
2. WHILE Programmatic_Scroll is active, WHEN the user generates a `touchstart` event, THE App SHALL cancel the active `requestAnimationFrame` loop within one animation frame.
3. WHILE Programmatic_Scroll is active, WHEN the user generates a `keydown` event, THE App SHALL cancel the active `requestAnimationFrame` loop within one animation frame.
4. THE App SHALL attach the cancellation listeners (`wheel`, `touchstart`, `keydown`) only while Programmatic_Scroll is active, and SHALL remove them as soon as the scroll is cancelled or completes.

### Requirement 5: Auto-Hide via IntersectionObserver

**User Story:** As a user who has scrolled to the findings manually, I want the Reveal Arrow to disappear automatically so that it does not obscure content I am reading.

#### Acceptance Criteria

1. WHEN the Findings_Section enters the viewport as reported by an `IntersectionObserver`, THE App SHALL hide the Reveal_Arrow.
2. THE App SHALL create the `IntersectionObserver` for `#findings-list` when the Reveal_Arrow is shown, and SHALL disconnect it when the Reveal_Arrow is hidden.
3. IF the Findings_Section is already in the viewport when the Reveal_Arrow would become visible, THEN THE App SHALL suppress the Reveal_Arrow entirely.

### Requirement 6: Strike Guard Integrity

**User Story:** As a developer, I want Programmatic_Scroll to be incapable of re-triggering the strike so that each analysis session fires the strike at most once.

#### Acceptance Criteria

1. THE App SHALL NOT attach the `pointermove` listener used by `pointerNearInput()` to any scroll container or document-level event handler introduced by the Reveal Arrow feature.
2. WHILE Programmatic_Scroll is active, THE App SHALL NOT dispatch or simulate pointer events that could invoke `pointerNearInput()`.
3. THE `strikeFired` flag SHALL transition from `false` to `true` at most once per analysis session; THE App SHALL NOT reset `strikeFired` to `false` except inside `reset()`.
4. IF `strikeFired` is `true` when the Reveal_Arrow scroll completes or is cancelled, THE App SHALL take no action to invoke `_triggerStrike()`.

### Requirement 7: Reset Cleanup

**User Story:** As a user starting a new analysis, I want all Reveal Arrow state from the previous session to be cleared so that the next analysis starts from a clean slate.

#### Acceptance Criteria

1. WHEN `reset()` is called, THE App SHALL hide the Reveal_Arrow.
2. WHEN `reset()` is called, THE App SHALL cancel any active `requestAnimationFrame` scroll loop.
3. WHEN `reset()` is called, THE App SHALL clear any pending fade-in timer for the Reveal_Arrow.
4. WHEN `reset()` is called, THE App SHALL disconnect any active `IntersectionObserver` for `#findings-list`.
5. WHEN `reset()` is called, THE App SHALL remove any active scroll-cancellation event listeners (`wheel`, `touchstart`, `keydown`).

### Requirement 8: Accessibility and Theme Compatibility

**User Story:** As a user of assistive technology or the parchment calm mode, I want the Reveal Arrow to remain operable and readable in all themes.

#### Acceptance Criteria

1. THE Reveal_Arrow SHALL meet WCAG 2.1 AA contrast requirements (minimum 4.5:1) in both the dark séance theme and the parchment calm mode.
2. THE Reveal_Arrow SHALL be focusable via keyboard Tab navigation and activatable via Enter or Space.
3. WHEN the CSS `invert-flash` class is present on `body`, THE Reveal_Arrow SHALL invert with the rest of the page (no special exclusion needed) since it is not yet visible at flash time.
4. THE Reveal_Arrow pulse animation SHALL be suppressed by the `prefers-reduced-motion: reduce` media query in CSS.

### Requirement 9: Static Deployment Compatibility

**User Story:** As a developer deploying to GitHub Pages, Vercel, or Netlify, I want the Reveal Arrow to require no build step, no npm packages, and no ES modules so that static deployment works without change.

#### Acceptance Criteria

1. THE Reveal_Arrow SHALL be implemented using only vanilla HTML, CSS, and JavaScript loaded via `<script>` tags in `index.html`.
2. THE App SHALL NOT introduce any `import` or `export` statements for the Reveal Arrow implementation.
3. THE App SHALL NOT introduce any external JavaScript or CSS files beyond the existing `style.css` and the six `.js` files already loaded in `index.html`.
