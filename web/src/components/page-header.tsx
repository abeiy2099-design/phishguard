"use client";

import { motion, useReducedMotion } from "motion/react";

export function PageHeader({ title, description, action }: { title: string; description?: string; action?: React.ReactNode }) {
  const reduce = useReducedMotion();
  return (
    <motion.header
      initial={reduce ? false : { opacity: 0, y: 6 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.25, ease: "easeOut" }}
      className="mb-6 flex flex-wrap items-end justify-between gap-3 border-b border-border pb-4"
    >
      <div className="min-w-0">
        <h1 className="text-lg font-semibold tracking-tight">{title}</h1>
        {description && <p className="mt-1 max-w-prose text-sm text-muted-foreground">{description}</p>}
      </div>
      {action}
    </motion.header>
  );
}
