import { cva, type VariantProps } from "class-variance-authority";
import type { HTMLAttributes } from "react";
import { cn } from "../../lib/utils";

const badgeVariants = cva(
  "inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 text-xs font-semibold transition-colors",
  {
    variants: {
      variant: {
        /* mint = proven/verified (Horkos semantic); amber is warnings-only elsewhere */
        default: "border-mint/45 bg-mint/10 text-mintsoft",
        secondary: "border-white/15 bg-white/5 text-mist",
        destructive: "border-red-400/50 bg-red-400/10 text-red-200",
        outline: "border-white/20 bg-transparent text-paper",
      },
    },
    defaultVariants: { variant: "default" },
  },
);

export interface BadgeProps extends HTMLAttributes<HTMLSpanElement>, VariantProps<typeof badgeVariants> {}

function Badge({ className, variant, ...props }: BadgeProps) {
  return <span className={cn(badgeVariants({ variant }), className)} {...props} />;
}

export { Badge, badgeVariants };
