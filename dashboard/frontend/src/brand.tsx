import type { SVGProps } from "react";
import type { Section } from "./routes";

const icons: Record<Section, string> = {
  Overview: "M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z",
  "Red Team": "M12 3 3 7v5c0 5 3 7 9 9 6-2 9-4 9-9V7z M9 12l6-3 M9 12l6 3",
  "Blue Team": "M12 3 3 7v5c0 5 3 7 9 9 6-2 9-4 9-9V7z M8 12l3 3 5-6",
};

export function NavIcon({ name, ...props }: { name: Section } & SVGProps<SVGSVGElement>) {
  return <svg viewBox="0 0 24 24" width="19" height="19" fill="none" stroke="currentColor"
    strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true" {...props}>
    <path d={icons[name]} />
  </svg>;
}

export function MarsMark({ className = "" }: { className?: string }) {
  return <svg className={className} viewBox="0 0 44 44" aria-hidden="true" fill="none">
    <rect width="44" height="44" rx="11" fill="#1D5BBD" />
    <path d="M10.5 31V13.5L22 25L33.5 13.5V31" stroke="white"
      strokeWidth="4.2" strokeLinejoin="round" strokeLinecap="round" />
    <circle cx="34" cy="10" r="2.2" fill="#C5E6FF" />
  </svg>;
}
