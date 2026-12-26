import { useEffect, useRef } from 'react';

const MAX_X = 10;
const MAX_Y = 6;

export default function Robot({ scanning = false }) {
  const robot = useRef(null);
  const visor = useRef(null);

  useEffect(() => {
    if (scanning) return;

    const motion = window.matchMedia('(prefers-reduced-motion: reduce)');
    const pointer = window.matchMedia('(any-pointer: fine)');
    if (!pointer.matches) return;

    let frame = 0;
    let x = 0;
    let y = 0;
    const eye = visor.current;

    function paint() {
      eye.style.setProperty('--look-x', `${x}px`);
      eye.style.setProperty('--look-y', `${y}px`);
      frame = 0;
    }

    function aim(event) {
      if (event.pointerType === 'touch' || motion.matches) return;
      const bounds = robot.current.getBoundingClientRect();
      x = MAX_X * Math.tanh((event.clientX - bounds.left - bounds.width / 2) / 260);
      y = MAX_Y * Math.tanh((event.clientY - bounds.top - bounds.height / 2) / 210);
      if (!frame) frame = requestAnimationFrame(paint);
    }

    function center() {
      x = 0;
      y = 0;
      if (!frame) frame = requestAnimationFrame(paint);
    }

    window.addEventListener('pointermove', aim, { passive: true });
    document.documentElement.addEventListener('pointerleave', center);
    window.addEventListener('blur', center);
    motion.addEventListener('change', center);
    return () => {
      window.removeEventListener('pointermove', aim);
      document.documentElement.removeEventListener('pointerleave', center);
      window.removeEventListener('blur', center);
      motion.removeEventListener('change', center);
      if (frame) cancelAnimationFrame(frame);
    };
  }, [scanning]);

  return (
    <svg ref={robot} className={scanning ? 'robot robot-scanning' : 'robot'} viewBox="0 0 142 110"
      fill="none" aria-hidden="true">
      <g className="robot-body" stroke="currentColor" strokeWidth="1.55" strokeLinecap="round" strokeLinejoin="round">
        <path d="M66 65v15m17-18v15c0 3-4 5-9 5-4 0-8-1-8-2" />
        <path d="M39 101c5-14 16-21 27-22m17-2c17 3 28 11 31 24M79 101c4-8 9-13 18-17M21 101h111" />
      </g>
      <g className="robot-head">
        <path className="robot-shell" d="M20 46c1-13 18-26 39-33 12-4 24-6 34-6 20 0 32 10 34 27 3 17-11 27-38 30l-40 1c-17 0-29-7-29-19Z"
          stroke="currentColor" strokeWidth="1.6" />
        <path d="M21 41c3-10 23-19 41-23 13-3 28-4 35 1 12 8 10 25 6 33-4 8-11 11-23 12m21-44c8-5 16-5 21-4"
          stroke="currentColor" strokeWidth="1.25" strokeLinecap="round" />
        <path className="robot-shell" d="M127 28c6-1 10 3 9 10l-1 6c-1 6-7 9-12 6l2-19c0-2 1-3 2-3Z"
          stroke="currentColor" strokeWidth="1.5" />
        <path d="M128 32c3 0 5 2 4 6l-1 6c-1 3-3 4-5 4" stroke="currentColor" strokeWidth="1.05" />
        <path ref={visor} className="robot-eye" d="M39 40h13m19 0h13" stroke="currentColor" strokeWidth="5.6" strokeLinecap="round" />
      </g>
    </svg>
  );
}

export function RecordLoader() {
  return (
    <div className="record-loader" role="status">
      <div className="scanner" aria-hidden="true">
        <span className="scanner-corners" />
        <span className="scanner-beam" />
        <Robot scanning />
      </div>
      <p>Loading records</p>
      <div className="loading-track" aria-hidden="true"><span /></div>
    </div>
  );
}
