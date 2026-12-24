import { useRef } from "react";

const clickGapMs = 800;

export function SidebarLogo({ onReveal }: { onReveal?: () => void }) {
  const clicks = useRef({ count: 0, last: 0 });
  const reset = () => { clicks.current.count = 0; };
  const icon = <img src="/nodalroute.svg" alt="" draggable={false} className="pointer-events-none size-[17px]" />;

  if (!onReveal) {
    return (
      <span aria-hidden="true" className="-mx-1 grid size-[25px] shrink-0 place-items-center rounded-md">
        {icon}
      </span>
    );
  }

  return (
    <button
      type="button"
      aria-label="NodalRoute"
      className="-mx-1 grid size-[25px] shrink-0 cursor-default place-items-center rounded-md"
      onPointerLeave={reset}
      onBlur={reset}
      onKeyDown={event => { if (event.repeat && event.key === "Enter") event.preventDefault(); }}
      onClick={({ timeStamp }) => {
        const sequence = clicks.current;
        if (timeStamp - sequence.last > clickGapMs) reset();
        sequence.last = timeStamp;
        if (++sequence.count === 5) {
          reset();
          onReveal();
        }
      }}
    >
      {icon}
    </button>
  );
}
