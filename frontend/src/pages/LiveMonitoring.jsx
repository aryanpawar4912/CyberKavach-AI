import React, { useEffect, useState, useCallback } from 'react';
import api from '../services/api';
import { useAuth } from '../context/AuthContext';

// Simple table for flows
const FlowTable = ({ flows }) => (
  <table style={{ width: '100%', borderCollapse: 'collapse' }}>
    <thead>
      <tr>
        <th>Src</th>
        <th>Dst</th>
        <th>Src Port</th>
        <th>Dst Port</th>
        <th>Protocol</th>
        <th>Direction</th>
        <th>Packets</th>
        <th>Bytes</th>
      </tr>
    </thead>
    <tbody>
      {flows.map((f, i) => (
        <tr key={i} style={{ borderBottom: '1px solid #ddd' }}>
          <td>{f.src || f.src_ip}</td>
          <td>{f.dst || f.dst_ip}</td>
          <td>{f.src_port}</td>
          <td>{f.dst_port}</td>
          <td>{f.protocol}</td>
          <td>{f.direction}</td>
          <td>{f.packets || f.packet_count}</td>
          <td>{f.bytes || f.byte_count}</td>
        </tr>
      ))}
    </tbody>
  </table>
);

const LiveMonitoring = () => {
  const { auth } = useAuth();
  const [status, setStatus] = useState(null);
  const [interfaces, setInterfaces] = useState([]);
  const [selectedInterface, setSelectedInterface] = useState('');
  const [flows, setFlows] = useState([]);
  const [error, setError] = useState(null);

  const fetchStatus = useCallback(async () => {
    try {
      const res = await api.get('/monitor/status/');
      setStatus(res.data);
    } catch (e) {
      setError(e.response?.data?.error || e.message);
    }
  }, []);

  const fetchInterfaces = useCallback(async () => {
    try {
      const res = await api.get('/monitor/interfaces/');
      setInterfaces(res.data.interfaces || []);
    } catch (e) {
      setError(e.response?.data?.error || e.message);
    }
  }, []);

  const fetchFlows = useCallback(async () => {
    try {
      const res = await api.get('/monitor/flows/');
      setFlows(res.data.flows || []);
    } catch (e) {
      setError(e.response?.data?.error || e.message);
    }
  }, []);

  const startCapture = async () => {
    if (!selectedInterface) return;
    try {
      await api.post('/monitor/start/', { interface: selectedInterface });
      await fetchStatus();
    } catch (e) {
      setError(e.response?.data?.error || e.message);
    }
  };

  const stopCapture = async () => {
    try {
      await api.post('/monitor/stop/');
      await fetchStatus();
    } catch (e) {
      setError(e.response?.data?.error || e.message);
    }
  };

  // Initial load
  useEffect(() => {
    fetchStatus();
    fetchInterfaces();
    fetchFlows();
  }, [fetchStatus, fetchInterfaces, fetchFlows]);

  // Poll every 2 seconds for status and flows
  useEffect(() => {
    const interval = setInterval(() => {
      fetchStatus();
      fetchFlows();
    }, 2000);
    return () => clearInterval(interval);
  }, [fetchStatus, fetchFlows]);

  if (!auth) return <div>Please log in to view live monitoring.</div>;

  return (
    <div style={{ padding: '1rem' }}>
      <h2>Live Monitoring</h2>
      {error && <div style={{ color: 'red' }}>{error}</div>}
      <div style={{ marginBottom: '1rem' }}>
        <strong>Status:</strong>{' '}
        {status?.running ? 'Running' : 'Stopped'} on {status?.interface || 'N/A'}
        <br />
        Packets captured: {status?.captured_packets ?? 0}, Bytes captured: {status?.captured_bytes ?? 0}
      </div>
      <div style={{ marginBottom: '1rem' }}>
        <label>
          Interface:{' '}
          <select value={selectedInterface} onChange={e => setSelectedInterface(e.target.value)}>
            <option value="">Select interface</option>
            {interfaces.map((i, idx) => (
              <option key={idx} value={i}>{i}</option>
            ))}
          </select>
        </label>
        <button onClick={startCapture} disabled={status?.running} style={{ marginLeft: '0.5rem' }}>
          Start
        </button>
        <button onClick={stopCapture} disabled={!status?.running} style={{ marginLeft: '0.5rem' }}>
          Stop
        </button>
      </div>
      <h3>Active Flows</h3>
      <FlowTable flows={flows} />
    </div>
  );
};

export default LiveMonitoring;
