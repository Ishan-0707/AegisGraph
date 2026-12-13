import { cva, type VariantProps } from "class-variance-authority";
import type { ButtonHTMLAttributes } from "react";

import { cn } from "@/lib/utils";

const buttonVariants = cva(
  "aegis-button inline-flex items-center justify-center gap-2 rounded-lg text-xs font-medium focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent-primary/50 disabled:pointer-events-none disabled:opacity-45",
  {
    variants: {
      variant: {
        primary:
          "bg-accent-primary text-[#07100c] font-semibold border border-accent-primary/80 hover:bg-emerald-300 shadow-sm",
        secondary:
          "bg-elevated text-text-primary border border-border-strong hover:bg-interactive hover:border-accent-primary/40 shadow-sm",
        ghost:
          "text-text-secondary hover:bg-elevated/80 hover:text-text-primary border border-transparent",
        danger:
          "bg-status-unhealthy/12 text-status-unhealthy border border-status-unhealthy/35 hover:bg-status-unhealthy/22",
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
