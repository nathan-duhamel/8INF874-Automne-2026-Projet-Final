"use client";

import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useLayoutEffect,
  useRef,
  useState,
  type KeyboardEvent as ReactKeyboardEvent,
  type MouseEvent as ReactMouseEvent,
  type ReactNode,
} from "react";
import styles from "./ContextMenu.module.css";

export type MenuItem =
  | {
      type?: "item";
      label: string;
      icon?: string;
      /** Shown right-aligned, e.g. "Ctrl K". Purely informational. */
      shortcut?: string;
      onSelect?: () => void;
      disabled?: boolean;
      danger?: boolean;
      /** Renders a check mark (radio/toggle items). */
      checked?: boolean;
      /** Opens a submenu instead of selecting. */
      items?: MenuItem[];
    }
  | { type: "separator" }
  | { type: "header"; label: string };

type Entry = Extract<MenuItem, { label: string; type?: "item" }>;

type OpenMenu = { x: number; y: number; items: MenuItem[]; key: number };

type ContextMenuApi = {
  /** Opens a menu at a point. Items that are `false`/`null` are dropped, so you can write `cond && {...}`. */
  openAt: (x: number, y: number, items: (MenuItem | false | null | undefined)[]) => void;
  close: () => void;
};

const ContextMenuContext = createContext<ContextMenuApi | null>(null);

const isEntry = (i: MenuItem): i is Entry => i.type === undefined || i.type === "item";
const isActionable = (i: MenuItem) => isEntry(i) && !i.disabled;

/** Drops falsy items and tidies separators (no doubles, none at the ends). */
function clean(items: (MenuItem | false | null | undefined)[]): MenuItem[] {
  const out: MenuItem[] = [];
  for (const item of items) {
    if (!item) continue;
    if (item.type === "separator" && (out.length === 0 || out[out.length - 1].type === "separator")) continue;
    out.push(item);
  }
  while (out.length && out[out.length - 1].type === "separator") out.pop();
  return out;
}

export function ContextMenuProvider({ children }: { children: ReactNode }) {
  const [menu, setMenu] = useState<OpenMenu | null>(null);
  const counter = useRef(0);

  const close = useCallback(() => setMenu(null), []);
  const openAt = useCallback<ContextMenuApi["openAt"]>((x, y, items) => {
    const list = clean(items);
    if (list.length === 0) return;
    setMenu({ x, y, items: list, key: ++counter.current });
  }, []);

  useEffect(() => {
    if (!menu) return;
    const onDown = (e: PointerEvent) => {
      if (!(e.target as Element).closest?.("[data-context-menu]")) close();
    };
    const onBlur = () => close();
    window.addEventListener("pointerdown", onDown, true);
    window.addEventListener("blur", onBlur);
    window.addEventListener("resize", onBlur);
    return () => {
      window.removeEventListener("pointerdown", onDown, true);
      window.removeEventListener("blur", onBlur);
      window.removeEventListener("resize", onBlur);
    };
  }, [menu, close]);

  return (
    <ContextMenuContext.Provider value={{ openAt, close }}>
      {children}
      {menu && <MenuList key={menu.key} items={menu.items} x={menu.x} y={menu.y} onClose={close} root />}
    </ContextMenuContext.Provider>
  );
}

function MenuList({
  items,
  x,
  y,
  onClose,
  root,
  /** for submenus: the parent row, so the submenu can flip to its left side */
  anchor,
  onBack,
}: {
  items: MenuItem[];
  x: number;
  y: number;
  onClose: () => void;
  root?: boolean;
  anchor?: DOMRect;
  onBack?: () => void;
}) {
  const ref = useRef<HTMLDivElement>(null);
  const [pos, setPos] = useState<{ left: number; top: number; origin: string } | null>(null);
  const [active, setActive] = useState(-1);
  const [sub, setSub] = useState<{ index: number; rect: DOMRect } | null>(null);
  const hoverTimer = useRef<ReturnType<typeof setTimeout>>(undefined);

  // keep the menu fully on screen, flipping like a native menu would
  useLayoutEffect(() => {
    const el = ref.current;
    if (!el) return;
    const { width, height } = el.getBoundingClientRect();
    const vw = window.innerWidth;
    const vh = window.innerHeight;
    let left = x;
    let top = y;
    let ox = "left";
    let oy = "top";
    if (left + width > vw - 6) {
      left = anchor ? anchor.left - width + 4 : x - width;
      ox = "right";
    }
    if (top + height > vh - 6) {
      top = anchor ? Math.max(6, vh - height - 6) : Math.max(6, y - height);
      oy = "bottom";
    }
    setPos({ left: Math.max(6, left), top: Math.max(6, top), origin: `${oy} ${ox}` });
    el.focus({ preventScroll: true });
  }, [x, y, anchor]);

  useEffect(() => () => clearTimeout(hoverTimer.current), []);

  const select = (index: number) => {
    const item = items[index];
    if (!item || !isEntry(item) || item.disabled) return;
    if (item.items) {
      const row = ref.current?.querySelectorAll<HTMLElement>("[data-row]")[index];
      if (row) setSub({ index, rect: row.getBoundingClientRect() });
      return;
    }
    onClose();
    item.onSelect?.();
  };

  const move = (dir: 1 | -1) => {
    if (!items.some(isActionable)) return;
    let i = active;
    do i = (i + dir + items.length) % items.length;
    while (!isActionable(items[i]));
    setActive(i);
  };

  const onKeyDown = (e: ReactKeyboardEvent) => {
    if (sub) return; // the submenu has focus and handles its own keys
    e.stopPropagation();
    switch (e.key) {
      case "ArrowDown":
        e.preventDefault();
        move(1);
        break;
      case "ArrowUp":
        e.preventDefault();
        move(-1);
        break;
      case "Enter":
      case " ":
        e.preventDefault();
        select(active);
        break;
      case "ArrowRight":
        if (active >= 0 && isEntry(items[active]) && (items[active] as Entry).items) select(active);
        break;
      case "ArrowLeft":
      case "Escape":
        e.preventDefault();
        if (onBack) onBack();
        else onClose();
        break;
    }
  };

  const subItem = sub ? (items[sub.index] as Entry) : null;

  return (
    <>
      <div
        ref={ref}
        data-context-menu
        role="menu"
        tabIndex={-1}
        className={`${styles.menu} ${root ? "" : styles.submenu}`}
        style={
          pos
            ? { left: pos.left, top: pos.top, transformOrigin: pos.origin }
            : { left: x, top: y, visibility: "hidden" }
        }
        onKeyDown={onKeyDown}
        onContextMenu={(e) => e.preventDefault()}
      >
        {items.map((item, i) => {
          if (item.type === "separator") return <div key={i} className={styles.separator} role="separator" />;
          if (item.type === "header")
            return (
              <div key={i} className={`label-sm ${styles.header}`}>
                {item.label}
              </div>
            );
          const hasSub = !!item.items;
          return (
            <button
              key={i}
              type="button"
              role="menuitem"
              data-row
              disabled={item.disabled}
              aria-haspopup={hasSub || undefined}
              aria-expanded={hasSub ? sub?.index === i : undefined}
              className={[
                styles.item,
                item.danger && styles.danger,
                (active === i || sub?.index === i) && styles.active,
              ]
                .filter(Boolean)
                .join(" ")}
              onPointerEnter={(e) => {
                setActive(i);
                clearTimeout(hoverTimer.current);
                const rect = e.currentTarget.getBoundingClientRect();
                // short delay so sweeping the pointer across doesn't flicker submenus open
                hoverTimer.current = setTimeout(() => setSub(hasSub && !item.disabled ? { index: i, rect } : null), hasSub ? 120 : 200);
              }}
              onClick={() => select(i)}
            >
              <span className={`material-symbols-rounded ${styles.icon}`}>
                {item.checked ? "check" : (item.icon ?? "")}
              </span>
              <span className={styles.label}>{item.label}</span>
              {item.shortcut && <span className={styles.shortcut}>{item.shortcut}</span>}
              {hasSub && <span className={`material-symbols-rounded ${styles.chevron}`}>chevron_right</span>}
            </button>
          );
        })}
      </div>
      {sub && subItem?.items && (
        <MenuList
          items={subItem.items}
          x={sub.rect.right - 4}
          y={sub.rect.top - 5}
          anchor={sub.rect}
          onClose={onClose}
          onBack={() => {
            setSub(null);
            ref.current?.focus();
          }}
        />
      )}
    </>
  );
}

export function useContextMenu() {
  const ctx = useContext(ContextMenuContext);
  if (!ctx) throw new Error("useContextMenu must be used within ContextMenuProvider");
  const { openAt, close } = ctx;

  /** Returns an onContextMenu handler that shows `items` at the pointer. */
  const menu = useCallback(
    (items: (MenuItem | false | null | undefined)[] | (() => (MenuItem | false | null | undefined)[])) =>
      (e: ReactMouseEvent) => {
        e.preventDefault();
        e.stopPropagation();
        openAt(e.clientX, e.clientY, typeof items === "function" ? items() : items);
      },
    [openAt]
  );

  /** Opens `items` below an element - for "⋯" buttons. */
  const fromButton = useCallback(
    (el: HTMLElement, items: (MenuItem | false | null | undefined)[]) => {
      const r = el.getBoundingClientRect();
      openAt(r.left, r.bottom + 4, items);
    },
    [openAt]
  );

  return { menu, openAt, fromButton, close };
}
