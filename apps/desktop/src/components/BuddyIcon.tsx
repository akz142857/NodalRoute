import { memo, useId } from "react";
import type { Buddy } from "../buddies";
import "./BuddyIcon.css";

type Props = { buddy: Buddy; variant: "nav" | "hero" | "choice" };

export default memo(function BuddyIcon({ buddy, variant }: Props) {
  // Gradients and <use> references share a document across the sidebar, palette and page.
  const id = useId();
  const Character = characters[buddy];
  return (
    <svg viewBox="0 0 112 112" aria-hidden="true" className={`buddy-icon buddy-${variant}`}>
      <Character id={id} />
    </svg>
  );
});

const characters = { ninja: Ninja, alchemist: Alchemist, wizard: Wizard };

function Face({ id }: { id: string }) {
  return (
    <>
      <defs>
        <linearGradient id={id + "horn"} x1=".08" y1=".38" x2=".9" y2=".6">
          <stop stopColor="#56505a" />
          <stop offset=".34" stopColor="#8d8080" />
          <stop offset=".7" stopColor="#4c4347" />
          <stop offset="1" stopColor="#292329" />
        </linearGradient>
        <linearGradient id={id + "fur"} x2=".25" y2="1">
          <stop stopColor="#6b5d61" />
          <stop offset=".5" stopColor="#41363d" />
          <stop offset="1" stopColor="#231f29" />
        </linearGradient>
        <radialGradient id={id + "face"} cx=".43" cy=".3" r=".66">
          <stop stopColor="#403741" />
          <stop offset="1" stopColor="#181621" />
        </radialGradient>
        <radialGradient id={id + "red"} cy=".78" r=".78">
          <stop stopColor="#ffad79" />
          <stop offset=".64" stopColor="#ff644f" />
          <stop offset="1" stopColor="#ff404c" />
        </radialGradient>
        <g id={id + "ear"}>
          <path d="M25 54C0 47 4 23 18 12Q22 9 21 15Q18 32 33 34Z" fill={`url(#${id}horn)`} stroke="#29222d" strokeWidth="2.5" />
          <path d="M10 26Q14 24 20 25M10 39Q13 34 24 32" fill="none" stroke="#211823" strokeWidth="2" opacity=".65" />
        </g>
        <g id={id + "pupil"}>
          <ellipse rx="7.7" ry="9.7" fill={`url(#${id}red)`} />
          <ellipse cx="-2.2" cy="-4" rx="2.7" ry="3.1" fill="#ffe5c8" />
        </g>
        <path id={id + "spark"} d="M0-10Q1-1 9 0Q1 1 0 10Q-1 1-9 0Q-1-1 0-10" fill="#ffe77f" stroke="#ffa934" strokeWidth="1.25" strokeLinejoin="round" />
      </defs>
      <use href={"#" + id + "ear"} />
      <use href={"#" + id + "ear"} transform="translate(112 0) scale(-1 1)" />
      <path d="M14 60Q15 36 42 27L39 22L52 25L57 20L60 24L73 21L70 26Q95 33 98 57L102 66L98 65L100 75L96 73Q91 97 63 98L56 102L50 99Q23 99 16 75L12 77L14 66L10 68Z" fill={`url(#${id}fur)`} stroke="#241c29" strokeWidth="2.5" strokeLinejoin="round" />
      <path d="M20 64C20 47 34 35 56 35S92 46 92 64Q92 90 56 90T20 64" fill={`url(#${id}face)`} />
      <path d="M26 76h6m48 0h6" stroke="#ff796f" strokeWidth="4" strokeLinecap="round" opacity=".47" />
    </>
  );
}

function Ninja({ id }: { id: string }) {
  return (
    <>
      <defs>
        <linearGradient id={id + "cloth"} x1=".1" x2=".8" y2="1">
          <stop stopColor="#67769f" />
          <stop offset=".44" stopColor="#3a4360" />
          <stop offset="1" stopColor="#191c32" />
        </linearGradient>
      </defs>
      <g className="buddy-nudge">
        <g className="buddy-scarf" fill={`url(#${id}cloth)`} stroke="#15182c" strokeWidth="2" strokeLinejoin="round">
          <path d="M85 45Q100 51 108 40L106 54Q94 59 85 48Z" />
          <path d="M88 47Q98 50 108 66L94 63Z" />
        </g>
        <g transform="translate(-2 2) translate(56 56) scale(.94) translate(-56 -56)">
          <Face id={id} />
          <path d="M13 48C18 3 94 3 99 48Q58 36 13 48" fill={`url(#${id}cloth)`} stroke="#14182b" strokeWidth="2.5" />
          <path d="M13 42Q51 23 99 41Q104 45 100 56Q58 40 12 56Q9 48 13 42Z" fill={`url(#${id}cloth)`} stroke="#14182b" strokeWidth="2.5" />
          <path d="M17 45Q34 37 56 37" fill="none" stroke="#8c9cc6" strokeLinecap="round" strokeWidth="2.5" opacity=".6" />
          <g className="buddy-glance">
            <use href={"#" + id + "pupil"} x="38" y="61" />
            <use href={"#" + id + "pupil"} x="74" y="61" />
            <path d="M28 50L47 58M84 50L65 58" stroke="#201a26" strokeLinecap="round" strokeWidth="4" />
          </g>
          <path d="M14 71C28 80 47 69 56 69S86 79 98 71Q98 91 78 98Q55 109 34 98Q16 91 14 71Z" fill={`url(#${id}cloth)`} stroke="#15182c" strokeWidth="2.5" />
          <path d="M22 82Q46 96 85 82Q51 102 22 82" fill="#737fa5" opacity=".4" />
        </g>
      </g>
    </>
  );
}

function Alchemist({ id }: { id: string }) {
  return (
    <>
      <defs>
        <linearGradient id={id + "brass"} x2=".2" y2="1">
          <stop stopColor="#fff3ad" />
          <stop offset=".41" stopColor="#ffcb6f" />
          <stop offset="1" stopColor="#ba6829" />
        </linearGradient>
        <linearGradient id={id + "lens"} x2=".5" y2="1">
          <stop stopColor="#1b1c30" />
          <stop offset=".48" stopColor="#4b4856" />
          <stop offset="1" stopColor="#a6633e" />
        </linearGradient>
        <g id={id + "glass"}>
          <circle cy="2" r="16" fill="#985127" stroke="#331b1c" strokeWidth="2" />
          <circle r="15" fill={`url(#${id}brass)`} stroke="#64301d" strokeWidth="1.5" />
          <circle r="10.8" fill={`url(#${id}lens)`} stroke="#67371e" strokeWidth="2" />
          <path d="M-7-1Q-6-6 0-7" fill="none" stroke="#fff5dc" strokeWidth="3.7" strokeLinecap="round" opacity=".86" />
          <circle cx="5" cy="5" r="2" fill="#ffbd5a" />
        </g>
      </defs>
      <Face id={id} />
      <path d="M34 93Q56 101 78 93Q70 105 56 104Q41 105 34 93" fill="#b56832" stroke="#40231f" strokeWidth="2" />
      <g className="buddy-surprise">
        <use href={"#" + id + "pupil"} x="38" y="65" />
        <use href={"#" + id + "pupil"} x="74" y="65" />
        <ellipse cx="56" cy="76" rx="3.7" ry="4.2" fill="#ff7c61" />
      </g>
      <g className="buddy-goggles">
        <path d="M13 49Q49 19 99 49L97 38Q54 8 15 38Z" fill="#ad6434" stroke="#47221c" strokeWidth="2.5" />
        <use href={"#" + id + "glass"} x="37" y="32" />
        <use href={"#" + id + "glass"} x="75" y="32" />
      </g>
      <g className="buddy-bubble" opacity="0">
        <circle cx="94" cy="69" r="8.3" fill="#ffb72a" stroke="#fff193" strokeWidth="1.8" />
        <circle cx="91" cy="66" r="2.5" fill="#fff" />
      </g>
      <path className="buddy-burst" d="M96 24v-4m8 8l3-3m-3 19 3 3m-18-3-3 3m2-19-3-3" opacity="0" stroke="#ffbe38" strokeWidth="3.3" strokeLinecap="round" />
    </>
  );
}

function Wizard({ id }: { id: string }) {
  return (
    <>
      <defs>
        <linearGradient id={id + "silk"} x1=".1" y1=".2" x2=".82" y2=".6">
          <stop stopColor="#6038a8" />
          <stop offset=".4" stopColor="#a36be2" />
          <stop offset="1" stopColor="#482574" />
        </linearGradient>
      </defs>
      <g transform="translate(0 4) translate(56 56) scale(.96) translate(-56 -56)">
        <Face id={id} />
        <use href={"#" + id + "pupil"} x="38" y="66" />
        <g className="buddy-wink">
          <use href={"#" + id + "pupil"} x="74" y="66" />
        </g>
        <path d="M49 76Q56 83 63 76" stroke="#ff785d" strokeWidth="3.7" fill="none" strokeLinecap="round" />
      </g>
      <g className="buddy-hat">
        <path d="M25 43C32 30 45 3 63 5C72 6 75 13 86 11Q84 20 73 22L85 43Z" fill={`url(#${id}silk)`} stroke="#2a183f" strokeWidth="2.5" strokeLinejoin="round" />
        <path d="M29 34Q56 26 79 33L85 44H23Z" fill="#ffca61" stroke="#713933" strokeWidth="1.5" />
        <path d="M7 50Q54 26 105 50C116 57 103 62 93 61Q56 44 19 61C9 63-4 56 7 50Z" fill={`url(#${id}silk)`} stroke="#311a50" strokeWidth="2.5" />
        <path d="M12 52Q40 40 61 42" stroke="#dbacff" strokeWidth="2.4" fill="none" opacity=".6" strokeLinecap="round" />
        <path className="buddy-stitch" d="M53 12L55.6 17.5L62 18L57 22L58 28L53 25L47 28L48.6 22L44 18L50 17.5Z" fill="#ffe478" />
        <use href={"#" + id + "spark"} transform="translate(67 23) scale(.39)" />
      </g>
      <g className="buddy-twinkle" opacity="0">
        <use href={"#" + id + "spark"} x="90" y="61" />
        <use href={"#" + id + "spark"} transform="translate(83 72) scale(.48)" />
      </g>
    </>
  );
}
