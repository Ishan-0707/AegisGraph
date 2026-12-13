import { useEffect, useRef, useState } from "react";

import { useReducedMotion } from "@/design-system/motion";

function parseNumericValue(value: string) {
  const numeric = Number(value.replaceAll(",", "").trim());
  return Number.isFinite(numeric) && value.trim() ? numeric : null;
}

function formatNumericValue(value: number) {
  return Math.round(value).toLocaleString();
}

export function AnimatedNumber({
  value,
  duration = 520,
}: {
  value: string;
  duration?: number;
}) {
  const prefersReducedMotion = useReducedMotion();
  const target = parseNumericValue(value);
  const currentValue = useRef(target ?? 0);
  const [displayValue, setDisplayValue] = useState(target === null ? value : "0");

  useEffect(() => {
    if (target === null) {
      currentValue.current = 0;
      setDisplayValue(value);
      return;
    }

    if (
      prefersReducedMotion
      || duration <= 0
      || typeof window.requestAnimationFrame !== "function"
    ) {
      currentValue.current = target;
      setDisplayValue(value);
      return;
    }

    const startValue = currentValue.current;
    if (startValue === target) {
      setDisplayValue(value);
      return;
    }

    const startTime = performance.now();
    let frameId = 0;
    const update = (now: number) => {
      const progress = Math.min(1, (now - startTime) / duration);
      const easedProgress = 1 - (1 - progress) ** 3;
      const nextValue = startValue + (target - startValue) * easedProgress;
      currentValue.current = nextValue;
      setDisplayValue(formatNumericValue(nextValue));

      if (progress < 1) {
        frameId = window.requestAnimationFrame(update);
      } else {
        currentValue.current = target;
        setDisplayValue(value);
      }
    };

    setDisplayValue(formatNumericValue(startValue));
    frameId = window.requestAnimationFrame(update);
    return () => window.cancelAnimationFrame(frameId);
  }, [duration, prefersReducedMotion, target, value]);

  return <span aria-live="off">{displayValue}</span>;
}
