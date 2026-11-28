import React, { useMemo } from 'react';
import * as THREE from 'three';
import { EARTH_RADIUS } from './globeUtils';

export default function EarthGrid() {
  const gridLines = useMemo(() => {
    const lines = [];
    const r = EARTH_RADIUS * 1.002;

    // Latitude circles (-60 to 60 deg, every 30 deg)
    for (let lat = -60; lat <= 60; lat += 30) {
      const phi = ((90 - lat) * Math.PI) / 180;
      const circleR = r * Math.sin(phi);
      const y = r * Math.cos(phi);
      const pts = [];
      const segments = 64;
      for (let i = 0; i <= segments; i++) {
        const theta = (i / segments) * Math.PI * 2;
        pts.push(new THREE.Vector3(circleR * Math.cos(theta), y, circleR * Math.sin(theta)));
      }
      lines.push({
        geometry: new THREE.BufferGeometry().setFromPoints(pts),
        color: lat === 0 ? '#19E6A0' : '#2D4E41',
        opacity: lat === 0 ? 0.5 : 0.35,
      });
    }

    // Longitude circles (every 45 deg)
    for (let lon = 0; lon < 180; lon += 45) {
      const pts = [];
      const segments = 64;
      const radLon = (lon * Math.PI) / 180;
      for (let i = 0; i <= segments; i++) {
        const theta = (i / segments) * Math.PI * 2;
        const x = r * Math.cos(theta) * Math.cos(radLon);
        const y = r * Math.sin(theta);
        const z = r * Math.cos(theta) * Math.sin(radLon);
        pts.push(new THREE.Vector3(x, y, z));
      }
      lines.push({
        geometry: new THREE.BufferGeometry().setFromPoints(pts),
        color: '#2D4E41',
        opacity: 0.35,
      });
    }

    return lines;
  }, []);

  return (
    <group>
      {gridLines.map((line, idx) => (
        <lineLoop key={idx} geometry={line.geometry}>
          <lineBasicMaterial
            color={line.color}
            transparent
            opacity={line.opacity}
            depthWrite={false}
          />
        </lineLoop>
      ))}
    </group>
  );
}
