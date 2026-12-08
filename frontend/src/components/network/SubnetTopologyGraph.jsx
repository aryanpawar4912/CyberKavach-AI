import React, { useMemo, useEffect, useRef, useState, useCallback } from 'react';
import {
  ReactFlow,
  Background,
  Controls,
  useNodesState,
  useEdgesState,
  useReactFlow,
  Handle,
  Position,
  Panel,
} from '@xyflow/react';
import { Router, Laptop, MonitorSmartphone } from 'lucide-react';
import '@xyflow/react/dist/style.css';

const ROLE_STYLES = {
  gateway: {
    bg: '#161b26',
    border: '#F5B942',
    badgeBg: 'rgba(245, 185, 66, 0.14)',
    badgeText: '#F5B942',
    label: 'GATEWAY',
    glow: 'rgba(245, 185, 66, 0.22)',
  },
  local: {
    bg: '#0c1f18',
    border: '#19E6A0',
    badgeBg: 'rgba(25, 230, 160, 0.15)',
    badgeText: '#19E6A0',
    label: 'LOCAL HOST',
    glow: 'rgba(25, 230, 160, 0.22)',
  },
  device: {
    bg: '#0f1726',
    border: '#35C7B8',
    badgeBg: 'rgba(53, 199, 184, 0.14)',
    badgeText: '#35C7B8',
    label: 'OBSERVED DEVICE',
    glow: 'rgba(53, 199, 184, 0.18)',
  },
};

function SubnetNode({ data, selected }) {
  const style = ROLE_STYLES[data.nodeRole] || ROLE_STYLES.device;
  const Icon =
    data.nodeRole === 'gateway'
      ? Router
      : data.nodeRole === 'local'
        ? Laptop
        : MonitorSmartphone;

  const macDisplay = data.mac_address || 'Unavailable';
  const mfgDisplay = data.manufacturer || 'Unknown';
  const tooltip = `${data.ip_address} | Role: ${style.label} | MAC: ${macDisplay} | Manufacturer: ${mfgDisplay} | Source: ${data.discovery_method || 'Observed'}`;

  return (
    <div
      title={tooltip}
      style={{
        background: style.bg,
        border: `1.5px solid ${selected || data.isHighlighted ? '#ffffff' : style.border}`,
        borderRadius: 10,
        padding: '9px 12px',
        minWidth: 168,
        maxWidth: 210,
        boxShadow:
          selected || data.isHighlighted
            ? `0 0 0 2px ${style.border}, 0 6px 18px ${style.glow}`
            : `0 4px 12px ${style.glow}`,
        cursor: 'pointer',
        transition: 'all 0.2s ease',
      }}
    >
      <Handle
        type="target"
        position={Position.Top}
        style={{ background: style.border, width: 7, height: 7, border: 'none' }}
      />
      <div className="flex items-start gap-2">
        <div
          className="mt-0.5 flex h-7 w-7 shrink-0 items-center justify-center rounded-md"
          style={{ background: style.badgeBg, color: style.badgeText }}
        >
          <Icon size={14} />
        </div>
        <div className="min-w-0 flex-1">
          <div className="flex items-center gap-1.5">
            <span
              className="rounded px-1.5 py-0.5 font-mono text-[8.5px] font-bold tracking-wider"
              style={{ background: style.badgeBg, color: style.badgeText }}
            >
              {style.label}
            </span>
          </div>
          <div className="mt-1 truncate font-mono text-xs font-bold text-white">
            {data.ip_address}
          </div>
          <div className="truncate font-mono text-[10px] text-[#8FA39A]">
            {data.hostname || mfgDisplay}
          </div>
        </div>
      </div>
      <Handle
        type="source"
        position={Position.Bottom}
        style={{ background: style.border, width: 7, height: 7, border: 'none' }}
      />
    </div>
  );
}

const nodeTypes = { subnetNode: SubnetNode };

function FitViewOnResize({ containerRef, nodeCount }) {
  const { fitView } = useReactFlow();

  useEffect(() => {
    const runFit = () => {
      window.requestAnimationFrame(() => {
        fitView({ padding: 0.32, duration: 150 });
      });
    };
    runFit();
    const el = containerRef?.current;
    if (!el || typeof ResizeObserver === 'undefined') return undefined;
    const ro = new ResizeObserver(() => runFit());
    ro.observe(el);
    return () => ro.disconnect();
  }, [fitView, containerRef, nodeCount]);

  return null;
}

export function buildSubnetTopology(devices = [], meta = {}) {
  const gatewayIp = meta.default_gateway || null;
  const localIp = meta.local_ipv4 || null;
  const ifaceName = meta.selected_interface || null;

  const byIp = new Map();
  devices.forEach((dev) => {
    if (dev?.ip_address) {
      byIp.set(dev.ip_address, dev);
    }
  });

  const nodes = [];
  const edges = [];

  const gatewayDev =
    devices.find((d) => d.is_gateway) ||
    (gatewayIp ? byIp.get(gatewayIp) : null) ||
    (gatewayIp
      ? {
          ip_address: gatewayIp,
          mac_address: null,
          manufacturer: 'Unknown',
          hostname: 'Default Gateway',
          is_gateway: true,
          is_local_host: false,
          discovery_method: 'os_route',
          status: 'observed',
          last_seen_at: meta.last_scan_at || null,
        }
      : null);

  const localDev =
    devices.find((d) => d.is_local_host) ||
    (localIp ? byIp.get(localIp) : null) ||
    (localIp
      ? {
          ip_address: localIp,
          mac_address: null,
          manufacturer: 'Unknown',
          hostname: 'Local Machine',
          is_gateway: false,
          is_local_host: true,
          discovery_method: 'local_interface',
          status: 'observed',
          last_seen_at: meta.last_scan_at || null,
        }
      : null);

  const otherDevices = devices.filter(
    (d) =>
      d.ip_address &&
      d.ip_address !== gatewayDev?.ip_address &&
      d.ip_address !== localDev?.ip_address
  );

  // Central Gateway at (0, 0)
  let gatewayNodeId = null;
  if (gatewayDev) {
    gatewayNodeId = `gw-${gatewayDev.ip_address}`;
    nodes.push({
      id: gatewayNodeId,
      type: 'subnetNode',
      position: { x: 0, y: 0 },
      data: {
        ...gatewayDev,
        nodeRole: 'gateway',
        interface_name: ifaceName,
        manufacturer: gatewayDev.manufacturer || 'Unknown',
      },
    });
  }

  // Local Machine above/beside Gateway
  if (localDev) {
    const localNodeId = `local-${localDev.ip_address}`;
    nodes.push({
      id: localNodeId,
      type: 'subnetNode',
      position: { x: gatewayNodeId ? 0 : -180, y: -185 },
      data: {
        ...localDev,
        nodeRole: 'local',
        interface_name: ifaceName,
        manufacturer: localDev.manufacturer || 'Unknown',
      },
    });
    if (gatewayNodeId) {
      edges.push({
        id: `edge-${localNodeId}-${gatewayNodeId}`,
        source: localNodeId,
        target: gatewayNodeId,
        label: ifaceName ? `${ifaceName} · Local Link` : 'Local Link',
        style: { stroke: '#19E6A0', strokeWidth: 2 },
      });
    }
  }

  // Distribute other discovered devices cleanly around/below Gateway
  const count = otherDevices.length;
  if (count > 0) {
    const cols = Math.min(4, Math.max(2, Math.ceil(Math.sqrt(count))));
    const spacingX = 250;
    const spacingY = 155;
    otherDevices.forEach((dev, idx) => {
      const row = Math.floor(idx / cols);
      const col = idx % cols;
      const rowCount = Math.min(cols, count - row * cols);
      const xOffset = (col - (rowCount - 1) / 2) * spacingX;
      const yOffset = 195 + row * spacingY;
      const nodeId = `dev-${dev.ip_address}`;
      nodes.push({
        id: nodeId,
        type: 'subnetNode',
        position: { x: xOffset, y: yOffset },
        data: {
          ...dev,
          nodeRole: 'device',
          interface_name: ifaceName,
          manufacturer: dev.manufacturer || 'Unknown',
        },
      });
      if (gatewayNodeId) {
        edges.push({
          id: `edge-${gatewayNodeId}-${nodeId}`,
          source: gatewayNodeId,
          target: nodeId,
          style: { stroke: '#35C7B8', strokeWidth: 1.5, strokeDasharray: '4 3' },
        });
      }
    });
  }

  return { nodes, edges };
}

export default function SubnetTopologyGraph({
  devices = [],
  meta = {},
  searchQuery = '',
  onSelectNode,
}) {
  const containerRef = useRef(null);
  const [roleFilter, setRoleFilter] = useState('all');

  const computed = useMemo(() => buildSubnetTopology(devices, meta), [devices, meta]);
  const [nodes, setNodes, onNodesChange] = useNodesState(computed.nodes);
  const [edges, setEdges, onEdgesChange] = useEdgesState(computed.edges);

  useEffect(() => {
    setNodes(computed.nodes);
    setEdges(computed.edges);
  }, [computed, setNodes, setEdges]);

  useEffect(() => {
    const q = searchQuery.trim().toLowerCase();
    setNodes((prev) =>
      prev.map((n) => {
        const match = q
          ? (n.data.ip_address || '').toLowerCase().includes(q) ||
            (n.data.mac_address || '').toLowerCase().includes(q) ||
            (n.data.manufacturer || '').toLowerCase().includes(q) ||
            (n.data.hostname || '').toLowerCase().includes(q)
          : false;
        const hiddenByRole = roleFilter !== 'all' && n.data.nodeRole !== roleFilter;
        return {
          ...n,
          hidden: hiddenByRole,
          data: { ...n.data, isHighlighted: match },
        };
      })
    );
  }, [searchQuery, roleFilter, setNodes]);

  const handleNodeClick = useCallback(
    (_, node) => {
      if (onSelectNode) onSelectNode(node);
    },
    [onSelectNode]
  );

  const handlePaneClick = useCallback(() => {
    if (onSelectNode) onSelectNode(null);
  }, [onSelectNode]);

  return (
    <div className="flex h-full w-full flex-col overflow-hidden rounded">
      {/* Top Non-Overlapping Filter Bar */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#1E2E28] bg-[#0E1512]/60 px-3 py-1.5 shrink-0">
        <div className="flex flex-wrap items-center gap-1">
          {[
            { id: 'all', label: 'All' },
            { id: 'gateway', label: 'Gateway' },
            { id: 'local', label: 'Local' },
            { id: 'device', label: 'Discovered' },
          ].map((item) => (
            <button
              key={item.id}
              type="button"
              onClick={() => setRoleFilter(item.id)}
              className={`px-2 py-0.5 rounded text-2xs font-mono transition-colors cursor-pointer ${
                roleFilter === item.id
                  ? 'bg-[#19E6A0]/15 text-[#19E6A0] font-semibold'
                  : 'text-text-secondary hover:text-text-primary'
              }`}
            >
              {item.label}
            </button>
          ))}
        </div>
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[10px] font-mono text-text-secondary">
          {[
            { color: '#F5B942', label: 'Default Gateway' },
            { color: '#19E6A0', label: 'Local Machine' },
            { color: '#35C7B8', label: 'Observed Device' },
          ].map(({ color, label }) => (
            <span key={label} className="inline-flex items-center gap-1.5 whitespace-nowrap">
              <span
                className="h-2 w-2 rounded-full shrink-0"
                style={{ background: color, boxShadow: `0 0 5px ${color}` }}
              />
              <span>{label}</span>
            </span>
          ))}
        </div>
      </div>

      {/* Unobstructed ReactFlow Canvas */}
      <div ref={containerRef} className="relative flex-1 min-h-[260px] w-full overflow-hidden">
        <ReactFlow
          nodes={nodes}
          edges={edges}
          onNodesChange={onNodesChange}
          onEdgesChange={onEdgesChange}
          onNodeClick={handleNodeClick}
          onPaneClick={handlePaneClick}
          nodeTypes={nodeTypes}
          defaultEdgeOptions={{
            labelStyle: { fill: '#D8E2DC', fontSize: 10, fontFamily: 'monospace' },
            labelBgStyle: { fill: '#0c1322', fillOpacity: 0.92, stroke: '#1E2E28', strokeWidth: 1 },
            labelBgPadding: [6, 3],
            labelBgBorderRadius: 4,
          }}
          fitView
          fitViewOptions={{ padding: 0.32 }}
          minZoom={0.25}
          maxZoom={2}
          style={{ background: 'transparent' }}
          proOptions={{ hideAttribution: true }}
        >
          <FitViewOnResize containerRef={containerRef} nodeCount={nodes.length} />
          <Background color="#1e2e28" gap={28} size={1} />
          <Controls className="!bg-[#0c1322] !border !border-[#1E2E28] !rounded-lg !shadow-panel [&>button]:!bg-[#0c1322] [&>button]:!border-[#1E2E28] [&>button]:!text-[#C8D6CF] [&>button]:!fill-[#C8D6CF] hover:[&>button]:!bg-[#16223b] hover:[&>button]:!text-[#19E6A0]" />
        </ReactFlow>
      </div>
    </div>
  );
}
