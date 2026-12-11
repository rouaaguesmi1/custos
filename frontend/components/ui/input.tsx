import * as React from "react";
import { cn } from "@/lib/utils";

const base = "h-9 rounded-full border border-line bg-white/[0.03] px-4 text-sm outline-none placeholder:text-muted focus:border-cyan/60";
export const Input = ({ className, ...props }: React.ComponentProps<"input">) => <input className={cn(base, className)} {...props} />;
export const Select = ({ className, ...props }: React.ComponentProps<"select">) => <select className={cn(base, "bg-surface px-3", className)} {...props} />;
