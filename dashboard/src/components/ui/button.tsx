import { Slot } from "@radix-ui/react-slot";
import { cva, type VariantProps } from "class-variance-authority";
import * as React from "react";
import { cn } from "../../lib/utils";

const buttonVariants = cva(
  "inline-flex items-center justify-center gap-2 whitespace-nowrap rounded-[10px] text-sm font-semibold transition-all duration-150 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--ring)] disabled:pointer-events-none disabled:opacity-50 [&_svg]:size-4 [&_svg]:shrink-0",
  {
    variants: {
      variant: {
        /* azure gradient primary (tokens: primary #2f9df6) */
        default: "bg-gradient-to-b from-[#2f9df6] to-[#0092f6] text-white shadow-sm hover:brightness-110 active:brightness-95",
        /* dark glass secondary */
        secondary: "border border-white/12 bg-white/5 text-paper shadow-sm backdrop-blur-md hover:border-primary/60 hover:bg-white/10",
        outline: "border border-white/15 bg-transparent text-paper hover:border-white/25 hover:bg-white/5",
        ghost: "text-mist hover:bg-white/5 hover:text-paper",
        /* coral tint destructive (reads on dark) */
        destructive: "border border-coral/40 bg-coral/15 text-[#ffb8ab] shadow-sm hover:bg-coral/25 hover:brightness-110",
      },
      size: {
        default: "h-10 px-4 py-2",
        sm: "h-8 rounded-lg px-3 text-xs",
        lg: "h-11 rounded-xl px-6",
        icon: "h-9 w-9",
      },
    },
    defaultVariants: { variant: "default", size: "default" },
  },
);

export interface ButtonProps
  extends React.ButtonHTMLAttributes<HTMLButtonElement>,
    VariantProps<typeof buttonVariants> {
  asChild?: boolean;
}

const Button = React.forwardRef<HTMLButtonElement, ButtonProps>(
  ({ className, variant, size, asChild = false, ...props }, ref) => {
    const Comp = asChild ? Slot : "button";
    return <Comp ref={ref} className={cn(buttonVariants({ variant, size }), className)} {...props} />;
  },
);
Button.displayName = "Button";

export { Button, buttonVariants };
