import { useEffect, useLayoutEffect, useRef, useState } from "react";

export type ContextMenuEntry =
  | {
      type?: "item";
      id: string;
      label: string;
      hint?: string;
      danger?: boolean;
      disabled?: boolean;
      onSelect: () => void;
    }
  | {
      type: "divider";
      id: string;
    };

export interface ContextMenuState {
  x: number;
  y: number;
  entries: ContextMenuEntry[];
}

export function ContextMenu({
  menu,
  onClose,
}: {
  menu: ContextMenuState | null;
  onClose: () => void;
}) {
  const ref = useRef<HTMLDivElement>(null);
  const [pos, setPos] = useState<{ left: number; top: number }>({ left: 0, top: 0 });

  useLayoutEffect(() => {
    if (!menu) return;
    const el = ref.current;
    const width = el?.offsetWidth ?? 230;
    const height = el?.offsetHeight ?? 200;
    const left = Math.min(menu.x, Math.max(8, window.innerWidth - width - 8));
    const top = Math.min(menu.y, Math.max(8, window.innerHeight - height - 8));
    setPos({ left, top });
  }, [menu]);

  useEffect(() => {
    if (!menu) return;
    const el = ref.current;
    const firstBtn = el?.querySelector<HTMLButtonElement>("button:not(:disabled)");
    firstBtn?.focus();

    function onMouseDown(event: MouseEvent) {
      if (ref.current && !ref.current.contains(event.target as Node)) {
        onClose();
      }
    }
    function onKeyDown(event: KeyboardEvent) {
      if (event.key === "Escape") {
        event.preventDefault();
        onClose();
        return;
      }
      if (!ref.current) return;
      const buttons = Array.from(
        ref.current.querySelectorAll<HTMLButtonElement>("button:not(:disabled)"),
      );
      if (buttons.length === 0) return;
      const idx = buttons.indexOf(document.activeElement as HTMLButtonElement);
      if (event.key === "ArrowDown") {
        event.preventDefault();
        buttons[(idx + 1) % buttons.length]?.focus();
      } else if (event.key === "ArrowUp") {
        event.preventDefault();
        buttons[(idx - 1 + buttons.length) % buttons.length]?.focus();
      }
    }
    function onWindowChange() {
      onClose();
    }

    window.addEventListener("mousedown", onMouseDown);
    window.addEventListener("keydown", onKeyDown);
    window.addEventListener("resize", onWindowChange);
    window.addEventListener("blur", onWindowChange);
    return () => {
      window.removeEventListener("mousedown", onMouseDown);
      window.removeEventListener("keydown", onKeyDown);
      window.removeEventListener("resize", onWindowChange);
      window.removeEventListener("blur", onWindowChange);
    };
  }, [menu, onClose]);

  if (!menu) return null;

  return (
    <div
      ref={ref}
      role="menu"
      className="wb-context-menu"
      style={{ left: pos.left, top: pos.top }}
    >
      {menu.entries.map((entry) =>
        entry.type === "divider" ? (
          <div key={entry.id} className="wb-context-divider" role="separator" />
        ) : (
          <button
            key={entry.id}
            type="button"
            role="menuitem"
            disabled={entry.disabled}
            className={entry.danger ? "wb-context-item is-danger" : "wb-context-item"}
            onClick={() => {
              onClose();
              entry.onSelect();
            }}
          >
            <span>{entry.label}</span>
            {entry.hint ? <span className="mono muted">{entry.hint}</span> : null}
          </button>
        ),
      )}
    </div>
  );
}
