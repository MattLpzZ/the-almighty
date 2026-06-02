import { useState, useCallback, useRef, useEffect, useMemo } from "react";
import * as d3 from "d3";
import * as topojson from "topojson-client";
import { WORLD_110, COUNTRIES } from "../data/datasets.js";
import { sc } from "../utils/helpers.js";

export default function GlobeMap({ devices, onSelect, selected, attacks, width: W, height: H }) {
  const svgRef = useRef(null);
  const [geo, setGeo] = useState(null);
  const [tooltip, setTooltip] = useState(null);
  const projRef = useRef(null);
  const [rotation, setRotation] = useState([-30, 0]);
  const [scale, setScale] = useState(1);
  const dragRef = useRef(null);

  useEffect(() => {
    fetch(WORLD_110).then(r => r.json()).then(data => {
      setGeo(topojson.feature(data, data.objects.countries));
    }).catch(() => {});
  }, []);

  const proj = useMemo(() => {
    const p = d3.geoNaturalEarth1().translate([W / 2, H / 2]).scale((W / 5.8) * scale).rotate(rotation);
    projRef.current = p;
    return p;
  }, [W, H, rotation, scale]);

  const pathGen = useMemo(() => d3.geoPath().projection(proj), [proj]);

  const handleWheel = useCallback(e => {
    e.preventDefault();
    setScale(s => Math.max(0.6, Math.min(8, s * (e.deltaY < 0 ? 1.12 : 0.9))));
  }, []);

  useEffect(() => {
    const el = svgRef.current; if (!el) return;
    el.addEventListener("wheel", handleWheel, { passive: false });
    return () => el.removeEventListener("wheel", handleWheel);
  }, [handleWheel]);

  const onDown = e => { dragRef.current = { x: e.clientX, y: e.clientY, r: [...rotation] }; };
  const onMove = e => {
    if (!dragRef.current) return;
    const dx = (e.clientX - dragRef.current.x) * 0.3 / scale;
    const dy = (e.clientY - dragRef.current.y) * 0.3 / scale;
    setRotation([dragRef.current.r[0] + dx, Math.max(-60, Math.min(60, dragRef.current.r[1] - dy))]);
  };
  const onUp = () => { dragRef.current = null; };

  const devPoints = useMemo(() => devices.map(d => {
    const p = proj([d.lng, d.lat]);
    const visible = p && d3.geoDistance([d.lng, d.lat], [-rotation[0], -rotation[1]]) < Math.PI / 2;
    return { ...d, px: p ? p[0] : 0, py: p ? p[1] : 0, visible };
  }), [devices, proj, rotation]);

  const attackLines = useMemo(() => attacks.slice(-20).map((a, i) => {
    const p1 = proj([a.fromLng, a.fromLat]);
    const p2 = proj([a.toLng, a.toLat]);
    if (!p1 || !p2) return null;
    return { ...a, x1: p1[0], y1: p1[1], x2: p2[0], y2: p2[1], i };
  }).filter(Boolean), [attacks, proj]);

  return (
    <div style={{ position: "relative", background: "#04060c", borderRadius: 12, overflow: "hidden", border: "1px solid #12182a" }}>
      <div style={{ position: "absolute", top: 0, left: 0, right: 0, height: 2, background: "linear-gradient(90deg,transparent,#32d74b44,transparent)", animation: "scanH 4s linear infinite", zIndex: 2, pointerEvents: "none" }} />
      <svg ref={svgRef} width={W} height={H}
        style={{ display: "block", cursor: dragRef.current ? "grabbing" : "grab", background: "radial-gradient(ellipse at center, #0a0e1a 0%, #04060c 70%)" }}
        onMouseDown={onDown} onMouseMove={onMove} onMouseUp={onUp} onMouseLeave={onUp}>
        <defs>
          <radialGradient id="glow2"><stop offset="0%" stopColor="#32d74b" stopOpacity="0.15" /><stop offset="100%" stopColor="transparent" /></radialGradient>
          <filter id="softGlow"><feGaussianBlur stdDeviation="3" result="blur" /><feMerge><feMergeNode in="blur" /><feMergeNode in="SourceGraphic" /></feMerge></filter>
        </defs>

        <path d={pathGen(d3.geoGraticule10())} fill="none" stroke="#0d1222" strokeWidth="0.3" />

        {geo && geo.features.map((f, i) => (
          <path key={i} d={pathGen(f)} fill="#0c1220" stroke="#162040" strokeWidth="0.4"
            onMouseEnter={e => e.target.style.fill = "#111a30"}
            onMouseLeave={e => e.target.style.fill = "#0c1220"} />
        ))}

        {Object.entries(COUNTRIES).map(([cc, c]) => {
          const count = devices.filter(d => d.cc === cc).length;
          if (!count) return null;
          const p = proj([c.lng, c.lat]);
          if (!p) return null;
          const r = Math.min(40, Math.sqrt(count) * 4 + 3);
          return <circle key={cc} cx={p[0]} cy={p[1]} r={r * scale} fill={count > 5 ? "#ff2d55" : "#32d74b"} opacity={0.06} filter="url(#softGlow)" />;
        })}

        {attackLines.map(a => (
          <g key={a.i}>
            <line x1={a.x1} y1={a.y1} x2={a.x2} y2={a.y2} stroke="#ff2d5566" strokeWidth={0.8} strokeDasharray="4,6">
              <animate attributeName="stroke-dashoffset" from="0" to="-20" dur="1s" repeatCount="indefinite" />
            </line>
            <circle cx={a.x2} cy={a.y2} r="4" fill="none" stroke="#ff2d55" strokeWidth="0.5" opacity="0.6">
              <animate attributeName="r" from="2" to="12" dur="1.5s" repeatCount="indefinite" />
              <animate attributeName="opacity" from="0.6" to="0" dur="1.5s" repeatCount="indefinite" />
            </circle>
          </g>
        ))}

        {devPoints.filter(d => d.visible).map(d => {
          const isSel = selected === d.ip; const col = sc(d.score);
          return (
            <g key={d.ip} style={{ cursor: "pointer" }} onClick={e => { e.stopPropagation(); onSelect(d.ip); }}
              onMouseEnter={() => setTooltip(d)} onMouseLeave={() => setTooltip(null)}>
              {d.honeypot && <circle cx={d.px} cy={d.py} r={6 / scale + 2} fill="none" stroke="#ffd60a" strokeWidth="0.8" strokeDasharray="2,2" opacity="0.5" />}
              {isSel && <circle cx={d.px} cy={d.py} r="8" fill="none" stroke={col} strokeWidth="1.5" opacity="0.4">
                <animate attributeName="r" from="4" to="18" dur="2s" repeatCount="indefinite" />
                <animate attributeName="opacity" from="0.5" to="0" dur="2s" repeatCount="indefinite" />
              </circle>}
              <circle cx={d.px} cy={d.py} r={isSel ? 4 : 2.2} fill={col} opacity={0.9} />
              {d.vulns.length > 0 && <circle cx={d.px + 3} cy={d.py - 3} r="2" fill="#ff2d55" stroke="#04060c" strokeWidth="0.5" />}
            </g>
          );
        })}

        {tooltip && tooltip.visible && (
          <g transform={`translate(${tooltip.px + 12},${tooltip.py - 10})`} style={{ pointerEvents: "none" }}>
            <rect x="0" y="-24" width="190" height="58" rx="6" fill="#0c1020ee" stroke="#1a2540" strokeWidth="0.5" />
            <text x="8" y="-8" fontSize="10" fill="#32d74b" fontFamily="monospace" fontWeight="700">{tooltip.ip}</text>
            <text x="8" y="5" fontSize="8" fill="#8e8e93" fontFamily="monospace">{tooltip.dev.icon} {tooltip.dev.type} • {tooltip.org}</text>
            <text x="8" y="17" fontSize="8" fill={sc(tooltip.score)} fontFamily="monospace">Score: {tooltip.score} • {tooltip.open.length} ports • {tooltip.vulns.length} CVEs</text>
            {tooltip.honeypot && <text x="8" y="28" fontSize="7" fill="#ffd60a" fontFamily="monospace">⚠ POSSIBLE HONEYPOT</text>}
          </g>
        )}

        <g transform={`translate(12,${H - 55})`}>
          <rect width="170" height="44" rx="6" fill="#0a0e18cc" stroke="#1a2540" strokeWidth="0.5" />
          <text x="8" y="14" fontSize="8" fill="#4a5568" fontFamily="monospace">Zoom: {scale.toFixed(1)}x • Scroll ↕</text>
          <text x="8" y="26" fontSize="8" fill="#4a5568" fontFamily="monospace">Rot: {rotation[0].toFixed(0)}° • Arrastra</text>
          <text x="8" y="38" fontSize="8" fill="#4a5568" fontFamily="monospace">{devPoints.filter(d => d.visible).length}/{devices.length} visibles</text>
        </g>
      </svg>
    </div>
  );
}
