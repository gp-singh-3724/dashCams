// Roving-tabindex arithmetic, kept out of the components so the frame list, the
// field trace and the hex dump all move the same way under the same keys.
//
// Roving rather than one tab stop per item: a 61-byte frame is 61 bytes in the
// dump, and making each of them a tab stop would put the rest of the page 61
// presses away. One tab stop enters the widget, arrows move inside it.

export type RovingOptions = {
  /** Item count. */
  readonly count: number;
  /** 1 for a list; the row width for a grid such as the hex dump. */
  readonly columns?: number;
};

/**
 * Returns the index a key press should move to, or null if the key is not one
 * this widget handles — in which case the caller must not preventDefault, so
 * that Tab, typing and browser shortcuts still work.
 */
export function rovingTarget(
  event: { key: string; ctrlKey: boolean; metaKey: boolean },
  current: number,
  { count, columns = 1 }: RovingOptions,
): number | null {
  if (count === 0) return null;
  const clamp = (i: number) => Math.max(0, Math.min(count - 1, i));
  const wholeWidget = event.ctrlKey || event.metaKey || columns === 1;

  switch (event.key) {
    case "ArrowDown":
      return clamp(current + columns);
    case "ArrowUp":
      return clamp(current - columns);
    case "ArrowRight":
      return columns === 1 ? null : clamp(current + 1);
    case "ArrowLeft":
      return columns === 1 ? null : clamp(current - 1);
    case "PageDown":
      return clamp(current + columns * 8);
    case "PageUp":
      return clamp(current - columns * 8);
    case "Home":
      // In a grid Home means "start of this row"; Ctrl/Cmd widens it to the
      // whole widget, which is the convention every grid on the web follows.
      return wholeWidget ? 0 : current - (current % columns);
    case "End":
      return wholeWidget
        ? count - 1
        : clamp(current - (current % columns) + columns - 1);
    default:
      return null;
  }
}

/**
 * Moves DOM focus to the item carrying `data-roving="<index>"` inside
 * `container`. Focus is moved imperatively rather than through an effect so
 * that it happens only in response to a key press, never on render — an effect
 * would steal focus every time a live frame arrived.
 */
export function focusRovingItem(
  container: HTMLElement | null,
  index: number,
): void {
  container
    ?.querySelector<HTMLElement>(`[data-roving="${index}"]`)
    ?.focus();
}
