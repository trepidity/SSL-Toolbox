import { useEffect, useRef, useState } from "react";
import type { ReactNode } from "react";

function readStoredSize(key: string, fallback: number, min: number, max: number): number {
  try {
    const raw = window.localStorage.getItem(key);
    if (!raw) return fallback;
    const parsed = Number(raw);
    if (!Number.isFinite(parsed)) return fallback;
    return Math.min(max, Math.max(min, parsed));
  } catch {
    return fallback;
  }
}

export function ResizableSplit({
  storageKey,
  side,
  defaultSize,
  minSize,
  maxSize,
  className = "",
  first,
  second,
  dividerLabel = "Resize panel",
}: {
  storageKey: string;
  side: "left" | "right";
  defaultSize: number;
  minSize: number;
  maxSize: number;
  className?: string;
  first: ReactNode;
  second: ReactNode;
  dividerLabel?: string;
}) {
  const containerRef = useRef<HTMLDivElement>(null);
  const [size, setSize] = useState<number>(() =>
    readStoredSize(storageKey, defaultSize, minSize, maxSize),
  );
  const [dragging, setDragging] = useState(false);

  useEffect(() => {
    try {
      window.localStorage.setItem(storageKey, String(Math.round(size)));
    } catch {
      /* Ignore storage quota / privacy restrictions. */
    }
  }, [storageKey, size]);

  function clampForContainer(nextSize: number): number {
    const width = containerRef.current?.clientWidth ?? 0;
    const dynamicMax = width > 0 ? Math.min(maxSize, Math.max(minSize, width - minSize - 16)) : maxSize;
    return Math.min(dynamicMax, Math.max(minSize, nextSize));
  }

  function startDrag(event: React.PointerEvent<HTMLDivElement>) {
    if (event.button !== 0) return;
    event.preventDefault();
    const startX = event.clientX;
    const startSize = size;
    setDragging(true);

    function onMove(moveEvent: PointerEvent) {
      const delta = moveEvent.clientX - startX;
      const rawNext = side === "left" ? startSize + delta : startSize - delta;
      setSize(clampForContainer(rawNext));
    }

    function onUp() {
      setDragging(false);
      window.removeEventListener("pointermove", onMove);
      window.removeEventListener("pointerup", onUp);
      window.removeEventListener("pointercancel", onUp);
    }

    window.addEventListener("pointermove", onMove);
    window.addEventListener("pointerup", onUp);
    window.addEventListener("pointercancel", onUp);
  }

  function onDividerKeyDown(event: React.KeyboardEvent<HTMLDivElement>) {
    const step = event.shiftKey ? 48 : 16;
    if (event.key === "ArrowLeft") {
      event.preventDefault();
      setSize((prev) => clampForContainer(side === "left" ? prev - step : prev + step));
    } else if (event.key === "ArrowRight") {
      event.preventDefault();
      setSize((prev) => clampForContainer(side === "left" ? prev + step : prev - step));
    } else if (event.key === "Home") {
      event.preventDefault();
      setSize(defaultSize);
    }
  }

  const template =
    side === "left"
      ? `${Math.round(size)}px 1px minmax(0, 1fr)`
      : `minmax(0, 1fr) 1px ${Math.round(size)}px`;

  return (
    <div
      ref={containerRef}
      className={`wb-resplit ${dragging ? "is-dragging" : ""} ${className}`.trim()}
      style={{ "--split-cols": template } as React.CSSProperties}
    >
      {first}
      <div
        role="separator"
        tabIndex={0}
        aria-orientation="vertical"
        aria-label={dividerLabel}
        aria-valuemin={minSize}
        aria-valuemax={maxSize}
        aria-valuenow={Math.round(size)}
        title="Drag to resize (or use Left/Right arrows, Home to reset)"
        className={dragging ? "wb-divider is-dragging" : "wb-divider"}
        onPointerDown={startDrag}
        onDoubleClick={() => setSize(defaultSize)}
        onKeyDown={onDividerKeyDown}
      />
      {second}
    </div>
  );
}
