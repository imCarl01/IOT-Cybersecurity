import React, { useState, useEffect, useRef, useCallback } from 'react';
import {
  LineChart, Line, BarChart, Bar, XAxis, YAxis,
  Tooltip, ResponsiveContainer, Cell
} from 'recharts';

const API = 'https://iot-cybersecurity.onrender.com/api' || 'http://localhost:5000/api';

const TYPE_COLORS = {
  router: '#1A0BBE', meter: '#37F25D', sensor: '#8A5DEE',
  camera: '#ef9f27', gateway: '#e24b4a', server: '#378add',
};
const ATTACK_COLORS = {
  ddos: '#e24b4a', portscan: '#ef9f27', mitm: '#a779f0',
  botnet: '#378add', normal: '#37F25D',
};
const ATTACK_ICONS = {
  ddos: '🔴', portscan: '🟠', mitm: '🟣', botnet: '🔵', normal: '🟢',
};

// ─── Styles (inline, no external CSS needed) ──────────────────────────────────
const S = {
  app: { minHeight: '100vh', background: '#0d0d0f', color: '#e2e2e2', fontSize: 13 },
  topbar: {
    display: 'flex', alignItems: 'center', justifyContent: 'space-between',
    padding: '10px 20px', background: '#111114', borderBottom: '1px solid #222',
  },
  title: { display: 'flex', alignItems: 'center', gap: 10, fontSize: 15, fontWeight: 600 },
  pulse: {
    width: 8, height: 8, borderRadius: '50%', background: '#37F25D',
    animation: 'pulse 1.4s ease-in-out infinite',
  },
  main: { display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: 10, padding: 12 },
  card: { background: '#111114', border: '1px solid #222', borderRadius: 10, padding: 14 },
  cardTitle: {
    fontSize: 11, fontWeight: 600, color: '#666', textTransform: 'uppercase',
    letterSpacing: '0.5px', marginBottom: 12, display: 'flex', alignItems: 'center',
    justifyContent: 'space-between',
  },
  badge: { padding: '2px 8px', borderRadius: 4, fontSize: 11, fontWeight: 600 },
  metricGrid: { display: 'grid', gridTemplateColumns: 'repeat(4, 1fr)', gap: 10, gridColumn: '1 / -1' },
  metric: { background: '#161619', borderRadius: 8, padding: '12px 14px' },
  metricLabel: { fontSize: 11, color: '#666', marginBottom: 4 },
  metricVal: { fontSize: 24, fontWeight: 600, lineHeight: 1 },
  metricSub: { fontSize: 10, color: '#444', marginTop: 4 },
  span2: { gridColumn: 'span 2' },
  span3: { gridColumn: '1 / -1' },
  logWrap: { height: 210, overflowY: 'auto', display: 'flex', flexDirection: 'column', gap: 3 },
  logEntry: { display: 'flex', alignItems: 'flex-start', gap: 6, padding: '4px 6px', borderRadius: 5, fontSize: 11 },
  logTs: { color: '#444', minWidth: 54, fontSize: 10, paddingTop: 1, fontFamily: 'monospace' },
  logMsg: { flex: 1, color: '#ccc' },
  logType: { fontSize: 10, padding: '1px 6px', borderRadius: 3, fontWeight: 600, whiteSpace: 'nowrap' },
  controlsRow: {
    gridColumn: '1 / -1', display: 'flex', gap: 8, alignItems: 'center',
    flexWrap: 'wrap', paddingTop: 4,
  },
  btn: {
    padding: '5px 12px', borderRadius: 6, border: '1px solid #333',
    background: '#161619', color: '#ccc', cursor: 'pointer', fontSize: 12,
    fontFamily: 'inherit', transition: 'background 0.15s',
  },
  btnDanger: { background: '#2a1010', borderColor: '#e24b4a', color: '#e24b4a' },
  btnClear: { background: '#0f1f0f', borderColor: '#37F25D', color: '#37F25D' },
  select: {
    padding: '5px 8px', borderRadius: 6, border: '1px solid #333',
    background: '#161619', color: '#ccc', fontSize: 12, fontFamily: 'inherit', cursor: 'pointer',
  },
  ctrlLabel: { fontSize: 11, color: '#555' },
  modelRow: { display: 'flex', alignItems: 'center', gap: 8, marginBottom: 8 },
  modelLabel: { fontSize: 11, color: '#888', minWidth: 100 },
  barWrap: { flex: 1, height: 8, background: '#1e1e22', borderRadius: 4, overflow: 'hidden' },
  modelPct: { fontSize: 11, fontWeight: 600, minWidth: 38, textAlign: 'right', color: '#aaa' },
};

// ─── Network Topology SVG ─────────────────────────────────────────────────────
function NetworkMap({ nodes, edges, nodeStates }) {
  const getColor = (node) => {
    const s = nodeStates[node.id] || 'normal';
    if (s === 'attack') return '#e24b4a';
    if (s === 'warning') return '#ef9f27';
    return TYPE_COLORS[node.type] || '#555';
  };

  const nodeMap = Object.fromEntries(nodes.map(n => [n.id, n]));

  return (
    <svg viewBox="0 0 480 190" width="100%" style={{ display: 'block' }}>
      <style>{`@keyframes ringPulse{0%,100%{opacity:.4;r:14px}50%{opacity:.1;r:18px}}.threat-ring{animation:ringPulse 1s ease-in-out infinite}`}</style>
      {/* Edges */}
      {edges.map(([a, b], i) => {
        const na = nodeMap[a], nb = nodeMap[b];
        if (!na || !nb) return null;
        return <line key={i} x1={na.x} y1={na.y} x2={nb.x} y2={nb.y} stroke="#222" strokeWidth="1" />;
      })}
      {/* Nodes */}
      {nodes.slice(0, 20).map(n => {
        const col = getColor(n);
        const attacked = (nodeStates[n.id] || 'normal') === 'attack';
        return (
          <g key={n.id}>
            {attacked && <circle cx={n.x} cy={n.y} r={14} fill={col} opacity={0.15} className="threat-ring" />}
            {n.type === 'sensor' ? (
              <polygon
                points={`${n.x},${n.y - 8} ${n.x + 8},${n.y} ${n.x},${n.y + 8} ${n.x - 8},${n.y}`}
                fill={col} opacity={0.9}
                stroke={attacked ? '#ff0000' : '#ffffff22'} strokeWidth={attacked ? 1.5 : 0.5}
              />
            ) : n.type === 'meter' || n.type === 'camera' ? (
              <circle cx={n.x} cy={n.y} r={7} fill={col} opacity={0.9}
                stroke={attacked ? '#ff0000' : '#ffffff22'} strokeWidth={attacked ? 1.5 : 0.5} />
            ) : (
              <rect x={n.x - 9} y={n.y - 7} width={18} height={14} rx={3} fill={col} opacity={0.9}
                stroke={attacked ? '#ff0000' : '#ffffff22'} strokeWidth={attacked ? 1.5 : 0.5} />
            )}
            <text x={n.x} y={n.y + 18} textAnchor="middle" fill="#555" fontSize={7} fontFamily="sans-serif">
              {n.id}
            </text>
          </g>
        );
      })}
      {/* Legend */}
      {Object.entries(TYPE_COLORS).map(([t, c], i) => (
        <g key={t}>
          <rect x={4 + i * 78} y={174} width={7} height={7} rx={1} fill={c} />
          <text x={14 + i * 78} y={181} fill="#555" fontSize={8} fontFamily="sans-serif">
            {t.charAt(0).toUpperCase() + t.slice(1)}
          </text>
        </g>
      ))}
    </svg>
  );
}

// ─── Main App ─────────────────────────────────────────────────────────────────
export default function App() {
  const [status, setStatus] = useState(null);
  const [topology, setTopology] = useState({ nodes: [], edges: [] });
  const [flows, setFlows] = useState([]);
  const [time, setTime] = useState('');
  const [intensity, setIntensity] = useState('0.20');
  const evtRef = useRef(null);

  // Clock
  useEffect(() => {
    const t = setInterval(() => setTime(new Date().toLocaleTimeString()), 1000);
    return () => clearInterval(t);
  }, []);

  // Poll status every second
  useEffect(() => {
    const poll = async () => {
      try {
        const r = await fetch(`${API}/status`);
        const d = await r.json();
        setStatus(d);
      } catch (e) {}
    };
    poll();
    const t = setInterval(poll, 1000);
    return () => clearInterval(t);
  }, []);

  // Poll topology every 1.5s
  useEffect(() => {
    const poll = async () => {
      try {
        const r = await fetch(`${API}/topology`);
        const d = await r.json();
        setTopology(d);
      } catch (e) {}
    };
    poll();
    const t = setInterval(poll, 1500);
    return () => clearInterval(t);
  }, []);

  // SSE stream for live flows
  useEffect(() => {
    const es = new EventSource(`${API}/stream`);
    evtRef.current = es;
    es.onmessage = (e) => {
      try {
        const d = JSON.parse(e.data);
        if (d.id) {
          setFlows(prev => [d, ...prev].slice(0, 80));
        }
      } catch (_) {}
    };
    return () => es.close();
  }, []);

  const injectAttack = async (type) => {
    await fetch(`${API}/inject`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ type }) });
  };

  const handleIntensity = async (val) => {
    setIntensity(val);
    await fetch(`${API}/intensity`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ value: parseFloat(val) }) });
  };

  const attackCounts = status?.attack_counts || {};
  const accHistory = (status?.accuracy_history || []).map((v, i) => ({ i, v }));
  const nodeStates = Object.fromEntries(
    (topology.nodes || []).map(n => [n.id, n.state || 'normal'])
  );
  const hasAttack = Object.values(nodeStates).some(s => s === 'attack');
  const hasWarn = Object.values(nodeStates).some(s => s === 'warning');

  const netStatusColor = hasAttack ? '#e24b4a' : hasWarn ? '#ef9f27' : '#37F25D';
  const netStatusText = hasAttack ? 'UNDER ATTACK' : hasWarn ? 'ALERT' : 'NORMAL';

  const barData = [
    { name: 'DDoS', count: attackCounts.ddos || 0, color: '#e24b4a' },
    { name: 'Port Scan', count: attackCounts.portscan || 0, color: '#ef9f27' },
    { name: 'MitM', count: attackCounts.mitm || 0, color: '#a779f0' },
    { name: 'Botnet', count: attackCounts.botnet || 0, color: '#378add' },
    { name: 'Normal', count: attackCounts.normal || 0, color: '#37F25D' },
  ];

  return (
    <div style={S.app}>
      <style>{`@keyframes pulse{0%,100%{opacity:1;transform:scale(1)}50%{opacity:.5;transform:scale(1.3)}}`}</style>

      {/* Top bar */}
      <div style={S.topbar}>
        <div style={S.title}>
          <div style={S.pulse} />
          IoT Cybersecurity Monitor — AI-Driven Threat Detection
        </div>
        <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
          <span style={{ ...S.badge, background: '#37F25D22', color: '#37F25D' }}>LIVE SIM</span>
          <span style={{ ...S.badge, background: netStatusColor + '22', color: netStatusColor }}>
            Network: {netStatusText}
          </span>
          <span style={{ fontSize: 12, color: '#555', fontFamily: 'monospace' }}>{time}</span>
        </div>
      </div>

      <div style={S.main}>
        {/* Metric cards */}
        <div style={S.metricGrid}>
          {[
            { label: 'Total Flows', val: (status?.total_flows || 0).toLocaleString(), sub: 'packets analysed', color: '#e2e2e2' },
            { label: 'Attacks Detected', val: (status?.total_attacks || 0).toLocaleString(), sub: 'this session', color: '#e24b4a' },
            { label: 'Detection Rate', val: status ? `${status.avg_accuracy.toFixed(1)}%` : '—', sub: 'voting ensemble', color: '#37F25D' },
            { label: 'Active Nodes', val: '50', sub: `${Object.values(nodeStates).filter(s => s === 'attack').length} under threat`, color: '#e2e2e2' },
          ].map(m => (
            <div key={m.label} style={S.metric}>
              <div style={S.metricLabel}>{m.label}</div>
              <div style={{ ...S.metricVal, color: m.color }}>{m.val}</div>
              <div style={S.metricSub}>{m.sub}</div>
            </div>
          ))}
        </div>

        {/* Network Topology */}
        <div style={{ ...S.card, ...S.span2 }}>
          <div style={S.cardTitle}>
            Network Topology — 50 IoT Nodes (3-Tier)
            <span style={{ ...S.badge, background: netStatusColor + '22', color: netStatusColor, fontSize: 10 }}>
              {hasAttack ? '⚠ Threats detected' : hasWarn ? '⚡ Anomaly' : '✓ All clear'}
            </span>
          </div>
          <NetworkMap nodes={topology.nodes || []} edges={topology.edges || []} nodeStates={nodeStates} />
        </div>

        {/* Model accuracy */}
        <div style={S.card}>
          <div style={S.cardTitle}>AI Model Performance</div>
          <ResponsiveContainer width="100%" height={100}>
            <LineChart data={accHistory}>
              <YAxis domain={[88, 100]} hide />
              <Tooltip formatter={(v) => `${v.toFixed(1)}%`} contentStyle={{ background: '#161619', border: '1px solid #333', borderRadius: 6, fontSize: 11 }} />
              <Line type="monotone" dataKey="v" stroke="#8A5DEE" strokeWidth={1.5} dot={false} />
            </LineChart>
          </ResponsiveContainer>
          <div style={{ marginTop: 12 }}>
            {[
              { label: 'Random Forest', pct: 97.3, color: '#37F25D' },
              { label: 'MLP Neural Net', pct: 95.1, color: '#1A0BBE' },
              { label: 'Voting Ensemble', pct: 98.2, color: '#8A5DEE' },
            ].map(m => (
              <div key={m.label} style={S.modelRow}>
                <span style={S.modelLabel}>{m.label}</span>
                <div style={S.barWrap}>
                  <div style={{ height: '100%', width: `${m.pct}%`, background: m.color, borderRadius: 4 }} />
                </div>
                <span style={S.modelPct}>{m.pct}%</span>
              </div>
            ))}
          </div>
        </div>

        {/* Attack distribution bar chart */}
        <div style={S.card}>
          <div style={S.cardTitle}>Attack Distribution</div>
          <ResponsiveContainer width="100%" height={140}>
            <BarChart data={barData} margin={{ top: 4, right: 4, bottom: 4, left: -20 }}>
              <XAxis dataKey="name" tick={{ fill: '#666', fontSize: 10 }} axisLine={false} tickLine={false} />
              <YAxis tick={{ fill: '#444', fontSize: 9 }} axisLine={false} tickLine={false} />
              <Tooltip contentStyle={{ background: '#161619', border: '1px solid #333', borderRadius: 6, fontSize: 11 }} />
              <Bar dataKey="count" radius={[3, 3, 0, 0]}>
                {barData.map((d, i) => <Cell key={i} fill={d.color} />)}
              </Bar>
            </BarChart>
          </ResponsiveContainer>
        </div>

        {/* Live alert log */}
        <div style={{ ...S.card, ...S.span2 }}>
          <div style={S.cardTitle}>
            Live Detection Feed
            <span style={{ fontSize: 10, color: '#444' }}>UNSW-NB15 feature schema · Voting Ensemble classifier</span>
          </div>
          <div style={S.logWrap}>
            {flows.map(f => {
              const isAttack = f.predicted !== 'normal';
              const col = ATTACK_COLORS[f.predicted] || '#37F25D';
              return (
                <div key={f.id} style={{
                  ...S.logEntry,
                  background: isAttack ? '#e24b4a0a' : 'transparent',
                  borderLeft: isAttack ? `2px solid ${col}` : '2px solid transparent',
                }}>
                  <span style={S.logTs}>{f.timestamp}</span>
                  <span style={{ fontSize: 12 }}>{ATTACK_ICONS[f.predicted] || '⚪'}</span>
                  <span style={S.logMsg}>
                    {f.src_ip} → {f.dst_ip} | {f.proto?.toUpperCase()} :{f.dport} |
                    {f.sbytes}↑ {f.dbytes}↓ bytes | {f.spkts}pkt | conf: {(f.confidence * 100).toFixed(1)}%
                    {!f.correct && <span style={{ color: '#e24b4a', marginLeft: 6 }}>⚡ misclassified</span>}
                  </span>
                  <span style={{ ...S.logType, background: col + '22', color: col }}>
                    {f.predicted.toUpperCase()}
                  </span>
                </div>
              );
            })}
          </div>
        </div>

        {/* Controls */}
        <div style={S.controlsRow}>
          <span style={S.ctrlLabel}>Attack Intensity:</span>
          <select style={S.select} value={intensity} onChange={e => handleIntensity(e.target.value)}>
            <option value="0.1">Low (10%)</option>
            <option value="0.2">Medium (20%)</option>
            <option value="0.4">High (40%)</option>
            <option value="0.7">Critical (70%)</option>
          </select>
          <span style={S.ctrlLabel}>Inject:</span>
          {['ddos', 'portscan', 'mitm', 'botnet'].map(t => (
            <button key={t} style={S.btn} onClick={() => injectAttack(t)}>
              {ATTACK_ICONS[t]} {t.charAt(0).toUpperCase() + t.slice(1)}
            </button>
          ))}
          <button style={{ ...S.btn, ...S.btnDanger }} onClick={() => injectAttack('all')}>⚡ All Attacks</button>
          <button style={{ ...S.btn, ...S.btnClear, marginLeft: 'auto' }} onClick={() => injectAttack('clear')}>✓ Clear</button>
        </div>
      </div>
    </div>
  );
}
