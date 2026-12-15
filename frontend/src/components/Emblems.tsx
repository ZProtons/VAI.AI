/**
 * Rub el Hizb (۞) — an eight-pointed star formed by a square
 * overlaid on the same square rotated 45°. Used as the visual
 * signature of VAI.AI, alongside a crescent and star.
 */

export function RubElHizb({
  className = "",
  strokeWidth = 4,
  centerDot = true,
}: {
  className?: string;
  strokeWidth?: number;
  centerDot?: boolean;
}) {
  return (
    <svg
      viewBox="0 0 100 100"
      className={className}
      fill="none"
      stroke="currentColor"
      strokeWidth={strokeWidth}
      aria-hidden="true"
    >
      {/* upright square */}
      <rect x="24" y="24" width="52" height="52" />
      {/* the same square, tilted 45° — completing the eight points */}
      <rect x="24" y="24" width="52" height="52" transform="rotate(45 50 50)" />
      {centerDot && <circle cx="50" cy="50" r="5" fill="currentColor" stroke="none" />}
    </svg>
  );
}

export function CrescentStar({ className = "" }: { className?: string }) {
  return (
    <svg viewBox="0 0 100 100" className={className} fill="currentColor" aria-hidden="true">
      {/* crescent — a great circle eclipsed by an off-center arc */}
      <path d="M62 4 A44 44 0 1 0 62 92 A52 52 0 1 1 62 4 Z" />
      {/* star nested in the crescent's opening */}
      <polygon points="76,23 78.8,31.1 87.4,31.3 80.6,36.5 83,44.7 76,40 69,44.7 71.4,36.5 64.6,31.3 73.2,31.1" />
    </svg>
  );
}

/** HUD-style corner brackets for dossier frames. */
export function CornerBrackets({ className = "" }: { className?: string }) {
  const b = "absolute w-3 h-3 border-current";
  return (
    <div className={`pointer-events-none absolute inset-0 ${className}`} aria-hidden="true">
      <span className={`${b} top-0 left-0 border-t border-l`} />
      <span className={`${b} top-0 right-0 border-t border-r`} />
      <span className={`${b} bottom-0 left-0 border-b border-l`} />
      <span className={`${b} bottom-0 right-0 border-b border-r`} />
    </div>
  );
}
