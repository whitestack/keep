import type { ReactNode } from "react";

/** A titled block of a pinned details card. */
export function DetailsSection({
  title,
  aside,
  children,
}: {
  title: string;
  aside?: ReactNode;
  children: ReactNode;
}) {
  return (
    <section className="border-t border-slate-200 px-4 py-3 dark:border-slate-700">
      <h3 className="mb-2 flex items-center text-[11px] font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
        {title}
        {aside && (
          <span className="ml-auto font-normal normal-case tracking-normal">
            {aside}
          </span>
        )}
      </h3>
      {children}
    </section>
  );
}
