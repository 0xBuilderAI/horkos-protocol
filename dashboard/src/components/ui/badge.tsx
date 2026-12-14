import { cva, type VariantProps } from "class-variance-authority";
import type { HTMLAttributes } from "react";
import { cn } from "../../lib/utils";

const badgeVariants = cva(
  "inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 text-xs font-semibold transition-colors",
  {
    variants: {
      variant: {
        /* mint = proven/verified (Horkos semantic); amber is warnings-only elsewhere.
           text-[#6ee7b7] (not mintsoft) so it reads on the dark theme. */
        default: "border-mint/40 bg-mint/10 text-[#6ee7b7]",
        secondary: "border-white/10 bg-white/5 text-mist backdrop-blur-sm",
        destructive: "border-coral/40 bg-coral/10 text-[#ffb8ab]",
        outline: "border-white/15 bg-transparent text-paper",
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
