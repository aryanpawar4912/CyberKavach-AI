import React from 'react';
import { Search, RotateCcw } from 'lucide-react';

export default function AlertFilters({
  search,
  onSearchChange,
  onSearchSubmit,
  severity,
  onSeverityChange,
  severities,
  status,
  onStatusChange,
  statuses,
  assignedTo,
  onAssignedToChange,
  analysts,
  onResetFilters,
}) {
  const isFiltered = Boolean(severity || status || assignedTo || search);

  return (
    <div className="p-3 border-b border-border bg-bg-secondary/40 rounded-lg border flex flex-wrap items-center justify-between gap-2.5">
      <div className="flex flex-wrap items-center gap-2">
        {/* Search */}
        <div className="flex items-center gap-1.5 bg-bg-card border border-border rounded-md px-2.5 py-1 text-xs">
          <Search size={12} className="text-text-muted flex-shrink-0" />
          <input
            value={search}
            onChange={(e) => onSearchChange(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Enter') {
                onSearchSubmit();
              }
            }}
            placeholder="Search prediction class, IP…"
            aria-label="Search alerts"
            className="bg-transparent text-xs outline-none text-text-primary placeholder-text-muted w-36 sm:w-48 font-mono"
          />
        </div>

        {/* Severity Filter */}
        <select
          value={severity}
          onChange={(e) => onSeverityChange(e.target.value)}
          aria-label="Filter by Severity"
          className="ck-input py-1 text-xs font-mono w-28 sm:w-32 bg-bg-card"
        >
          {severities.map((s) => (
            <option key={s} value={s}>
              {s ? s.toUpperCase() : 'ALL SEVERITY'}
            </option>
          ))}
        </select>

        {/* Status Filter */}
        <select
          value={status}
          onChange={(e) => onStatusChange(e.target.value)}
          aria-label="Filter by Status"
          className="ck-input py-1 text-xs font-mono w-32 sm:w-36 bg-bg-card"
        >
          {statuses.map((st) => (
            <option key={st.value} value={st.value}>
              {st.label.toUpperCase()}
            </option>
          ))}
        </select>

        {/* Analyst Assignment Filter */}
        <select
          value={assignedTo}
          onChange={(e) => onAssignedToChange(e.target.value)}
          aria-label="Filter by Assigned Analyst"
          className="ck-input py-1 text-xs font-mono w-36 sm:w-44 bg-bg-card"
        >
          <option value="">ALL ASSIGNEES</option>
          <option value="unassigned">UNASSIGNED</option>
          <option value="me">ASSIGNED TO ME</option>
          <optgroup label="SECURITY ANALYSTS">
            {analysts.map((a) => (
              <option key={a.id} value={String(a.id)}>
                {a.username} ({a.role || 'Analyst'})
              </option>
            ))}
          </optgroup>
        </select>

        {/* Reset Filters */}
        {isFiltered && (
          <button
            type="button"
            onClick={onResetFilters}
            className="ck-btn py-1 px-2 text-2xs font-mono flex items-center gap-1 text-text-muted hover:text-text-primary transition-colors"
            title="Reset active filters"
          >
            <RotateCcw size={10} />
            <span>RESET</span>
          </button>
        )}
      </div>
    </div>
  );
}
