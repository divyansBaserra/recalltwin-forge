import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  CommandPaletteItem,
  filterCommandPaletteItems,
} from '../utils/navigationModel';

interface Props {
  open: boolean;
  items: CommandPaletteItem[];
  onClose: () => void;
  onSelectItem: (item: CommandPaletteItem) => void;
}

const CATEGORY_HEADING: Record<CommandPaletteItem['category'], string> = {
  ACTION: 'Contextual Quick Actions',
  RELEASE: 'Package Releases',
  FINDING: 'Security Advisories',
};

export const CommandPaletteModal: React.FC<Props> = ({
  open,
  items,
  onClose,
  onSelectItem,
}) => {
  const [query, setQuery] = useState<string>('');
  const [activeIndex, setActiveIndex] = useState<number>(0);
  const inputRef = useRef<HTMLInputElement | null>(null);
  const previousFocusRef = useRef<HTMLElement | null>(null);
  const optionRefs = useRef<Array<HTMLButtonElement | null>>([]);

  const visibleItems = useMemo(
    () => filterCommandPaletteItems(items, query),
    [items, query],
  );

  const handleDismiss = () => {
    onClose();
    const prev = previousFocusRef.current;
    if (prev && prev.isConnected) {
      window.requestAnimationFrame(() => prev.focus());
    }
  };

  useEffect(() => {
    if (!open) return;
    previousFocusRef.current =
      document.activeElement instanceof HTMLElement ? document.activeElement : null;
    setQuery('');
    setActiveIndex(0);
    const id = window.setTimeout(() => {
      inputRef.current?.focus();
    }, 10);
    return () => window.clearTimeout(id);
  }, [open]);

  useEffect(() => {
    if (activeIndex >= visibleItems.length) {
      setActiveIndex(Math.max(0, visibleItems.length - 1));
    }
  }, [visibleItems.length, activeIndex]);

  useEffect(() => {
    if (!open) return;
    optionRefs.current[activeIndex]?.scrollIntoView({ block: 'nearest' });
  }, [open, activeIndex, visibleItems.length]);

  useEffect(() => {
    if (!open) return;
    const onCaptureEscape = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        e.stopPropagation();
        handleDismiss();
      }
    };
    window.addEventListener('keydown', onCaptureEscape, { capture: true });
    return () => window.removeEventListener('keydown', onCaptureEscape, { capture: true });
  }, [open, onClose]);

  if (!open) return null;

  const handleKeyDown = (e: React.KeyboardEvent) => {
    if (e.key === 'Escape') {
      e.preventDefault();
      handleDismiss();
      return;
    }
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      if (visibleItems.length > 0) {
        setActiveIndex((prev) => (prev + 1) % visibleItems.length);
      }
      return;
    }
    if (e.key === 'ArrowUp') {
      e.preventDefault();
      if (visibleItems.length > 0) {
        setActiveIndex((prev) => (prev - 1 + visibleItems.length) % visibleItems.length);
      }
      return;
    }
    if (e.key === 'Home') {
      e.preventDefault();
      setActiveIndex(0);
      return;
    }
    if (e.key === 'End' && visibleItems.length > 0) {
      e.preventDefault();
      setActiveIndex(visibleItems.length - 1);
      return;
    }
    if (e.key === 'Enter' && visibleItems[activeIndex]) {
      e.preventDefault();
      const target = visibleItems[activeIndex];
      if (!target.disabled) {
        onSelectItem(target);
      }
    }
  };

  let lastCategory: CommandPaletteItem['category'] | null = null;

  return (
    <div
      className="rt-modal-backdrop rt-palette-backdrop"
      role="dialog"
      aria-modal="true"
      aria-label="Command palette"
      onClick={(e) => {
        if (e.target === e.currentTarget) handleDismiss();
      }}
      onKeyDown={handleKeyDown}
    >
      <div className="rt-palette-dialog">
        <div className="rt-palette-input-row">
          <svg width="15" height="15" viewBox="0 0 16 16" fill="none" aria-hidden="true">
            <circle cx="7" cy="7" r="5" stroke="currentColor" strokeWidth="1.5" />
            <path d="M11 11L14.5 14.5" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" />
          </svg>
          <input
            ref={inputRef}
            type="text"
            className="rt-palette-input"
            placeholder="Jump to release, package, advisory CVE, or run action..."
            aria-label="Search releases, packages, advisories, and actions"
            value={query}
            onChange={(e) => {
              setQuery(e.target.value);
              setActiveIndex(0);
            }}
          />
          <button
            type="button"
            className="rt-palette-esc-btn"
            aria-label="Close command palette"
            onClick={handleDismiss}
          >
            Esc
          </button>
        </div>

        <div className="rt-palette-list" role="listbox" aria-label="Command results">
          {visibleItems.length === 0 ? (
            <div className="rt-palette-empty">
              No releases, advisories, or actions match "{query.trim()}".
            </div>
          ) : (
            visibleItems.map((item, idx) => {
              const showGroup = item.category !== lastCategory;
              lastCategory = item.category;
              const isSelected = idx === activeIndex;
              return (
                <React.Fragment key={item.id}>
                  {showGroup && (
                    <div className="rt-palette-group">{CATEGORY_HEADING[item.category]}</div>
                  )}
                  <button
                    ref={(el) => {
                      optionRefs.current[idx] = el;
                    }}
                    type="button"
                    role="option"
                    aria-selected={isSelected}
                    disabled={item.disabled}
                    className={`rt-palette-item ${isSelected ? 'rt-palette-item-active' : ''}`}
                    onMouseEnter={() => setActiveIndex(idx)}
                    onClick={() => {
                      if (!item.disabled) onSelectItem(item);
                    }}
                  >
                    <span className="rt-palette-icon" aria-hidden="true">
                      {item.category === 'RELEASE' && (
                        <svg width="14" height="14" viewBox="0 0 16 16" fill="none">
                          <polygon points="8,1.5 13.5,4.5 13.5,11.5 8,14.5 2.5,11.5 2.5,4.5" stroke="currentColor" strokeWidth="1.4" />
                        </svg>
                      )}
                      {item.category === 'FINDING' && (
                        <svg width="14" height="14" viewBox="0 0 16 16" fill="none">
                          <path d="M8 2L14 13H2L8 2Z" stroke="currentColor" strokeWidth="1.4" strokeLinejoin="round" />
                          <path d="M8 6.5V9.2" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" />
                        </svg>
                      )}
                      {item.category === 'ACTION' && (
                        <svg width="14" height="14" viewBox="0 0 16 16" fill="none">
                          <path d="M3 8H13M9.5 4.5L13 8L9.5 11.5" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" strokeLinejoin="round" />
                        </svg>
                      )}
                    </span>
                    <span className="rt-palette-copy">
                      <span className="rt-palette-title">{item.title}</span>
                      <span className="rt-palette-sub">
                        {item.disabled && item.disabledReason ? item.disabledReason : item.subtitle}
                      </span>
                    </span>
                    <span className="rt-palette-hint">
                      {item.category === 'ACTION' ? 'Run' : item.category === 'FINDING' ? 'Triage' : 'Select'}
                    </span>
                  </button>
                </React.Fragment>
              );
            })
          )}
        </div>

        <div className="rt-palette-footer">
          <span>Up/Down navigate</span>
          <span>Enter select</span>
          <span>Esc close</span>
        </div>
      </div>
    </div>
  );
};
