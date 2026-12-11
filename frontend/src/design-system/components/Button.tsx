import { cva, type VariantProps } from "class-variance-authority";
import type { ButtonHTMLAttributes } from "react";

import { cn } from "@/lib/utils";

const buttonVariants = cva(
  "inline-flex items-center justify-center gap-2 rounded-lg text-xs font-medium transition-all focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent-primary/35 disabled:pointer-events-none disabled:opacity-50",
  {
    variants: {
      variant: {
        primary:
          "bg-accent-primary text-white border border-accent-primary hover:bg-blue-700 shadow-sm",
        secondary:
          "bg-surface text-text-primary border border-border-strong hover:bg-elevated shadow-[0_1px_2px_rgba(15,23,42,0.04)]",
        ghost: "text-text-secondary hover:bg-elevated hover:text-text-primary",
        danger:
          "bg-status-unhealthy/10 text-status-unhealthy border border-status-unhealthy/35 hover:bg-status-unhealthy/20",
      },
      size: {
        sm: "h-7.5 px-2.5 py-1",
        md: "h-8.5 px-3.5 py-1.5",
        icon: "h-8 w-8",
      },
    },
    defaultVariants: {
      variant: "secondary",
      size: "md",
    },
  },
);

export interface ButtonProps
  extends ButtonHTMLAttributes<HTMLButtonElement>,
    VariantProps<typeof buttonVariants> {}

export function Button({ className, variant, size, ...props }: ButtonProps) {
  return (
    <button
      className={cn(buttonVariants({ variant, size }), className)}
      {...props}
    />
  );
}
