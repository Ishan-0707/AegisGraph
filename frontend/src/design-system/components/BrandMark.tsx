export function BrandMark({ className = "h-5 w-5" }: { className?: string }) {
  return (
    <svg
      viewBox="0 0 32 32"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      className={className}
      data-testid="aegis-brand-mark"
      aria-hidden="true"
    >
      <path
        d="M16 2.5L27.5 8.5V16.8C27.5 23.1 22.6 27.9 16 30C9.4 27.9 4.5 23.1 4.5 16.8V8.5L16 2.5Z"
        stroke="currentColor"
        strokeWidth="1.75"
        fill="rgba(67, 200, 148, 0.1)"
      />
      <path
        d="M16 7.5L22.5 13L19.5 21.5H12.5L9.5 13L16 7.5Z"
        stroke="rgba(67, 200, 148, 0.75)"
        strokeWidth="1.2"
      />
      <path d="M16 7.5V15.5M16 15.5L22.5 13M16 15.5L19.5 21.5M16 15.5L12.5 21.5M16 15.5L9.5 13" stroke="rgba(197, 169, 111, 0.8)" strokeWidth="1.1" />
      <circle cx="16" cy="7.5" r="1.6" fill="#43C894" />
      <circle cx="22.5" cy="13" r="1.4" fill="#C5A96F" />
      <circle cx="9.5" cy="13" r="1.4" fill="#43C894" />
      <circle cx="19.5" cy="21.5" r="1.4" fill="#C5A96F" />
      <circle cx="12.5" cy="21.5" r="1.4" fill="#53C994" />
      <circle cx="16" cy="15.5" r="2" fill="#E8EEE9" />
    </svg>
  );
}
