import { useEffect, useRef, useState } from 'react';

const EYE_TRAVEL_X = 4;
const EYE_TRAVEL_Y = 2.5;
const HEAD_TILT = 6;
const HEAD_NOD = 0.035;
const REACTIONS = ['greet', 'scan', 'curious', 'double-blink'];
const REACTION_DURATION = 900;
const BLINK_DURATION = 180;

function nextBlinkDelay() {
  return 4000 + Math.random() * 4000;
}

export default function Robot({ booting = false }) {
  const robot = useRef(null);
  const reactionIndex = useRef(0);
  const reactionTimer = useRef(0);
  const [reaction, setReaction] = useState('');
  const [blinking, setBlinking] = useState(false);

  function reactToClick() {
    window.clearTimeout(reactionTimer.current);
    const expression = REACTIONS[reactionIndex.current];
    reactionIndex.current = (reactionIndex.current + 1) % REACTIONS.length;
    setReaction(expression);
    reactionTimer.current = window.setTimeout(() => setReaction(''), REACTION_DURATION);
  }

  useEffect(() => () => window.clearTimeout(reactionTimer.current), []);

  useEffect(() => {
    if (booting || reaction) return;
    const motion = window.matchMedia('(prefers-reduced-motion: reduce)');
    let nextTimer;
    let closeTimer;

    function clearTimers() {
      window.clearTimeout(nextTimer);
      window.clearTimeout(closeTimer);
    }

    function schedule() {
      clearTimers();
      setBlinking(false);
      if (motion.matches || document.hidden) return;
      nextTimer = window.setTimeout(() => {
        setBlinking(true);
        closeTimer = window.setTimeout(schedule, BLINK_DURATION);
      }, nextBlinkDelay());
    }

    schedule();
    motion.addEventListener('change', schedule);
    document.addEventListener('visibilitychange', schedule);
    return () => {
      clearTimers();
      motion.removeEventListener('change', schedule);
      document.removeEventListener('visibilitychange', schedule);
    };
  }, [booting, reaction]);

  useEffect(() => {
    if (booting) return;

    const motion = window.matchMedia('(prefers-reduced-motion: reduce)');
    const pointer = window.matchMedia('(any-pointer: fine)');
    const element = robot.current;
    let frame = 0;
    let position = null;

    function paint() {
      let x = 0;
      let y = 0;
      if (position) {
        const bounds = element.getBoundingClientRect();
        x = Math.tanh((position.x - bounds.left - bounds.width / 2) / 260);
        y = Math.tanh((position.y - bounds.top - bounds.height / 2) / 210);
      }

      element.style.setProperty('--look-x', `${x * EYE_TRAVEL_X}px`);
      element.style.setProperty('--look-y', `${y * EYE_TRAVEL_Y}px`);
      element.style.setProperty('--head-tilt', `${x * HEAD_TILT}deg`);
      element.style.setProperty('--head-nod', `${1 - y * HEAD_NOD}`);
      frame = 0;
    }

    function aim(event) {
      if (event.pointerType === 'touch' || !pointer.matches || motion.matches) return;
      position = { x: event.clientX, y: event.clientY };
      if (!frame) frame = requestAnimationFrame(paint);
    }

    function center() {
      position = null;
      if (!frame) frame = requestAnimationFrame(paint);
    }

    window.addEventListener('pointermove', aim, { passive: true });
    document.documentElement.addEventListener('pointerleave', center);
    window.addEventListener('blur', center);
    motion.addEventListener('change', center);
    pointer.addEventListener('change', center);
    return () => {
      window.removeEventListener('pointermove', aim);
      document.documentElement.removeEventListener('pointerleave', center);
      window.removeEventListener('blur', center);
      motion.removeEventListener('change', center);
      pointer.removeEventListener('change', center);
      if (frame) cancelAnimationFrame(frame);
    };
  }, [booting]);

  return (
    <button type="button" className="robot-trigger" aria-label="Interact with the robot"
      onClick={reactToClick} disabled={booting}>
      <svg ref={robot} className={booting ? 'robot robot-booting' : 'robot'} viewBox="0 0 142 110"
        fill="none" aria-hidden="true" data-reaction={booting ? undefined : reaction || undefined}
        data-blinking={!booting && !reaction && blinking ? "true" : undefined}>
        <defs>
          <linearGradient id="robot-metal" gradientUnits="userSpaceOnUse" x1="20" y1="8" x2="105" y2="100">
            <stop offset="0" stopColor="#e0e5e9" />
            <stop offset=".36" stopColor="#88949e" />
            <stop offset=".58" stopColor="#d2dbe1" />
            <stop offset="1" stopColor="#929da6" />
          </linearGradient>
          <linearGradient id="robot-eye-metal" gradientUnits="userSpaceOnUse" x1="0" y1="37" x2="0" y2="43">
            <stop offset="0" stopColor="#d8e0e6" />
            <stop offset=".45" stopColor="#f0f3f5" />
            <stop offset="1" stopColor="#a1adb7" />
          </linearGradient>
        </defs>
        <g className="robot-body" stroke="currentColor" strokeWidth="1.55" strokeLinecap="round" strokeLinejoin="round">
          <path d="M66 65v15m17-18v15c0 3-4 5-9 5-4 0-8-1-8-2" />
          <path d="M39 101c5-14 16-21 27-22m17-2c17 3 28 11 31 24M79 101c4-8 9-13 18-17M21 101h111" />
        </g>
        <g className="robot-head">
          <g className="robot-expression">
            <path className="robot-shell" d="M20 46c1-13 18-26 39-33 12-4 24-6 34-6 20 0 32 10 34 27 3 17-11 27-38 30l-40 1c-17 0-29-7-29-19Z"
              stroke="currentColor" strokeWidth="1.6" />
            <path d="M21 41c3-10 23-19 41-23 13-3 28-4 35 1 12 8 10 25 6 33-4 8-11 11-23 12m21-44c8-5 16-5 21-4"
              stroke="currentColor" strokeWidth="1.25" strokeLinecap="round" />
            <path className="robot-shell" d="M127 28c6-1 10 3 9 10l-1 6c-1 6-7 9-12 6l2-19c0-2 1-3 2-3Z"
              stroke="currentColor" strokeWidth="1.5" />
            <path d="M128 32c3 0 5 2 4 6l-1 6c-1 3-3 4-5 4" stroke="currentColor" strokeWidth="1.05" />
            <g className="robot-eyelids">
              <path className="robot-eye" d="M39 40h13m19 0h13" stroke="currentColor" strokeWidth="5.6" strokeLinecap="round" />
              <path className="robot-smile" d="M39 42q6.5-9 13 0m19 0q6.5-9 13 0" stroke="currentColor" strokeWidth="3.5" strokeLinecap="round" />
            </g>
          </g>
        </g>
      </svg>
    </button>
  );
}

