import React from 'react';
import { LucideIcon } from 'lucide-react';

export interface SectionNavItem {
  id: string;
  label: string;
  icon: LucideIcon;
  count?: number;
}

export interface SectionNavGroup {
  label: string;
  items: SectionNavItem[];
}

interface Props {
  groups: SectionNavGroup[];
  activeId: string;
  onSelect: (id: string) => void;
  children: React.ReactNode;
}

export const SectionRail: React.FC<Props> = ({ groups, activeId, onSelect, children }) => {
  return (
    <div className="flex flex-col lg:flex-row gap-8 items-start">
      <aside className="w-full lg:w-52 shrink-0 lg:sticky lg:top-0">
        <nav className="space-y-4">
          {groups.map((group, idx) => (
            <div
              key={group.label}
              className={idx > 0 ? 'pt-3 border-t border-slate-800/70' : ''}
            >
              <div className="px-2.5 pb-1.5 text-[11px] font-medium text-slate-400">
                {group.label}
              </div>
              <div className="flex lg:flex-col gap-1 overflow-x-auto lg:overflow-visible">
                {group.items.map(({ id, label, icon: Icon, count }) => {
                  const active = activeId === id;
                  return (
                    <button
                      key={id}
                      type="button"
                      onClick={() => onSelect(id)}
                      className={`ck-subnav-item shrink-0 lg:w-full flex items-center justify-between gap-2 px-2.5 py-2 rounded-lg text-[13px] transition ${
                        active
                          ? 'ck-subnav-item-active'
                          : 'text-slate-400 hover:text-white hover:bg-slate-800/40'
                      }`}
                    >
                      <span className="flex items-center gap-2.5 min-w-0">
                        <Icon className="w-4 h-4 shrink-0 opacity-75" />
                        <span className="truncate">{label}</span>
                      </span>
                      {typeof count === 'number' && (
                        <span className="text-[11px] text-slate-500 tabular-nums">
                          {count}
                        </span>
                      )}
                    </button>
                  );
                })}
              </div>
            </div>
          ))}
        </nav>
      </aside>
      <div className="flex-1 min-w-0 w-full space-y-5">{children}</div>
    </div>
  );
};
