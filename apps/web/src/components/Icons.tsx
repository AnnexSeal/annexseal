import type { SVGProps } from 'react';

type IconProps = SVGProps<SVGSVGElement> & { size?: number };

export function AnnexSealMark({ size = 28, ...props }: IconProps) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 32 32"
      fill="none"
      aria-hidden="true"
      {...props}
    >
      <rect width="32" height="32" rx="6" className="mark-bg" />
      <path
        d="M11.1 5.6H20.9L26.4 11.1V20.9L20.9 26.4H11.1L5.6 20.9V11.1L11.1 5.6Z"
        className="mark-outer"
        strokeWidth="1.5"
      />
      <path
        d="M13.1 10.6H18.9L21.4 13.1V18.9L18.9 21.4H13.1L10.6 18.9V13.1L13.1 10.6Z"
        className="mark-inner"
        strokeWidth="1.5"
      />
      <rect x="14.5" y="14.5" width="3" height="3" className="mark-core" />
      <path
        d="M16 5.6V8.4M16 23.6V26.4M5.6 16H8.4M23.6 16H26.4"
        className="mark-inner"
        strokeWidth="1.35"
        strokeLinecap="square"
      />
    </svg>
  );
}

export function IconArrowRight({ size = 15, ...props }: IconProps) {
  return (
    <svg width={size} height={size} viewBox="0 0 16 16" fill="none" aria-hidden="true" {...props}>
      <path d="M3 8H12.5M8.5 4L12.5 8L8.5 12" stroke="currentColor" strokeWidth="1.5" strokeLinecap="square" />
    </svg>
  );
}

export function IconArrowUpRight({ size = 14, ...props }: IconProps) {
  return (
    <svg width={size} height={size} viewBox="0 0 16 16" fill="none" aria-hidden="true" {...props}>
      <path d="M4.5 11.5L11.5 4.5M6 4.5H11.5V10" stroke="currentColor" strokeWidth="1.5" strokeLinecap="square" />
    </svg>
  );
}

export function IconCheck({ size = 14, ...props }: IconProps) {
  return (
    <svg width={size} height={size} viewBox="0 0 16 16" fill="none" aria-hidden="true" {...props}>
      <path d="M3.2 8.4L6.4 11.6L12.8 4.8" stroke="currentColor" strokeWidth="1.65" strokeLinecap="square" />
    </svg>
  );
}

export function IconCross({ size = 14, ...props }: IconProps) {
  return (
    <svg width={size} height={size} viewBox="0 0 16 16" fill="none" aria-hidden="true" {...props}>
      <path d="M4.2 4.2L11.8 11.8M11.8 4.2L4.2 11.8" stroke="currentColor" strokeWidth="1.5" strokeLinecap="square" />
    </svg>
  );
}

export function IconCopy({ size = 14, ...props }: IconProps) {
  return (
    <svg width={size} height={size} viewBox="0 0 16 16" fill="none" aria-hidden="true" {...props}>
      <rect x="5.5" y="5.5" width="8" height="8" rx="1" stroke="currentColor" strokeWidth="1.4" />
      <path d="M3.5 10.5H2.5V2.5H10.5V3.5" stroke="currentColor" strokeWidth="1.4" strokeLinecap="square" />
    </svg>
  );
}

export function IconSun({ size = 14, ...props }: IconProps) {
  return (
    <svg width={size} height={size} viewBox="0 0 16 16" fill="none" aria-hidden="true" {...props}>
      <circle cx="8" cy="8" r="2.8" stroke="currentColor" strokeWidth="1.4" />
      <path
        d="M8 1.5V3M8 13V14.5M1.5 8H3M13 8H14.5M3.4 3.4L4.5 4.5M11.5 11.5L12.6 12.6M12.6 3.4L11.5 4.5M4.5 11.5L3.4 12.6"
        stroke="currentColor"
        strokeWidth="1.35"
        strokeLinecap="square"
      />
    </svg>
  );
}

export function IconMoon({ size = 14, ...props }: IconProps) {
  return (
    <svg width={size} height={size} viewBox="0 0 16 16" fill="none" aria-hidden="true" {...props}>
      <path
        d="M13.2 9.8A5.4 5.4 0 0 1 6.2 2.8A5.6 5.6 0 1 0 13.2 9.8Z"
        stroke="currentColor"
        strokeWidth="1.4"
        strokeLinejoin="miter"
      />
    </svg>
  );
}

export function IconShieldLock({ size = 18, ...props }: IconProps) {
  return (
    <svg width={size} height={size} viewBox="0 0 20 20" fill="none" aria-hidden="true" {...props}>
      <path d="M10 2.2L16.8 4.8V10.1C16.8 14.1 13.9 16.9 10 18.2C6.1 16.9 3.2 14.1 3.2 10.1V4.8L10 2.2Z" stroke="currentColor" strokeWidth="1.4" />
      <rect x="7.5" y="9.4" width="5" height="4" stroke="currentColor" strokeWidth="1.3" />
      <path d="M8.5 9.4V8A1.5 1.5 0 0 1 11.5 8V9.4" stroke="currentColor" strokeWidth="1.3" />
    </svg>
  );
}

export function IconWrenchHeal({ size = 18, ...props }: IconProps) {
  return (
    <svg width={size} height={size} viewBox="0 0 20 20" fill="none" aria-hidden="true" {...props}>
      <path d="M4 5.5H16M4 10H11.5M4 14.5H9.5" stroke="currentColor" strokeWidth="1.4" strokeLinecap="square" />
      <path d="M12.5 13.5L14.5 15.5L18 11.5" stroke="currentColor" strokeWidth="1.5" strokeLinecap="square" />
    </svg>
  );
}

export function IconRadarVex({ size = 18, ...props }: IconProps) {
  return (
    <svg width={size} height={size} viewBox="0 0 20 20" fill="none" aria-hidden="true" {...props}>
      <circle cx="10" cy="10" r="7.2" stroke="currentColor" strokeWidth="1.4" />
      <circle cx="10" cy="10" r="3.4" stroke="currentColor" strokeWidth="1.2" strokeDasharray="2 2" />
      <path d="M10 10L15 5" stroke="currentColor" strokeWidth="1.4" />
      <circle cx="10" cy="10" r="1.2" fill="currentColor" />
    </svg>
  );
}

export function IconDiffMerge({ size = 18, ...props }: IconProps) {
  return (
    <svg width={size} height={size} viewBox="0 0 20 20" fill="none" aria-hidden="true" {...props}>
      <circle cx="5.5" cy="5.5" r="2.2" stroke="currentColor" strokeWidth="1.4" />
      <circle cx="5.5" cy="14.5" r="2.2" stroke="currentColor" strokeWidth="1.4" />
      <circle cx="14.5" cy="10" r="2.2" stroke="currentColor" strokeWidth="1.4" />
      <path d="M7.7 5.5H10.5V10H12.3M7.7 14.5H10.5V10" stroke="currentColor" strokeWidth="1.4" />
    </svg>
  );
}

export function IconStampArchive({ size = 18, ...props }: IconProps) {
  return (
    <svg width={size} height={size} viewBox="0 0 20 20" fill="none" aria-hidden="true" {...props}>
      <path d="M7 2.8H13L17.2 7V13L13 17.2H7L2.8 13V7L7 2.8Z" stroke="currentColor" strokeWidth="1.4" />
      <path d="M7.2 10.2L9.2 12.2L13 8.2" stroke="currentColor" strokeWidth="1.5" strokeLinecap="square" />
    </svg>
  );
}

export function IconKey({ size = 14, ...props }: IconProps) {
  return (
    <svg width={size} height={size} viewBox="0 0 16 16" fill="none" aria-hidden="true" {...props}>
      <circle cx="5.2" cy="8" r="2.6" stroke="currentColor" strokeWidth="1.4" />
      <path d="M7.8 8H14M11.6 8V10.2M13.5 8V9.6" stroke="currentColor" strokeWidth="1.4" strokeLinecap="square" />
    </svg>
  );
}

export function IconUpload({ size = 14, ...props }: IconProps) {
  return (
    <svg width={size} height={size} viewBox="0 0 16 16" fill="none" aria-hidden="true" {...props}>
      <path d="M8 10.5V3M5 5.8L8 2.8L11 5.8M2.8 11.5V13.2H13.2V11.5" stroke="currentColor" strokeWidth="1.4" strokeLinecap="square" />
    </svg>
  );
}
