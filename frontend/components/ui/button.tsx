import { Slot } from "@radix-ui/react-slot";
import { cva, type VariantProps } from "class-variance-authority";
import * as React from "react";
import { cn } from "@/lib/utils";

const variants = cva(
  "inline-flex items-center justify-center gap-2 whitespace-nowrap rounded-full text-sm font-medium transition disabled:pointer-events-none disabled:opacity-50 [&_svg]:size-4 cursor-pointer",
  {
    variants: {
      variant: {
        default: "bg-cyan text-bg hover:brightness-110 shadow-[0_0_24px_-6px_rgb(34_211_238/0.8)]",
        outline: "border border-line bg-white/[0.02] hover:bg-white/[0.07]",
        ghost: "hover:bg-white/[0.07] text-muted hover:text-ink",
        success: "bg-ok/15 text-ok border border-ok/30 hover:bg-ok/25",
        danger: "bg-crit/10 text-crit border border-crit/30 hover:bg-crit/20",
      },
      size: { default: "h-9 px-4", sm: "h-8 px-3 text-xs" },
    },
    defaultVariants: { variant: "default", size: "default" },
  },
);

export function Button({ className, variant, size, asChild, ...props }: React.ComponentProps<"button"> & VariantProps<typeof variants> & { asChild?: boolean }) {
  const Comp = asChild ? Slot : "button";
  return <Comp className={cn(variants({ variant, size }), className)} {...props} />;
}
