import React, { useMemo } from 'react';
import * as THREE from 'three';
import { EARTH_RADIUS, ILLUSTRATIVE_ARCS, createArcCurve } from './globeUtils';

export default function NetworkArcs() {
  const arcs = useMemo(() => {
    return ILLUSTRATIVE_ARCS.map((arc) => {
      const curve = createArcCurve(
        arc.from[0],
        arc.from[1],
        arc.to[0],
        arc.to[1],
        EARTH_RADIUS * 1.002,
        0.18
      );
      const points = curve.getPoints(40);
      const geometry = new THREE.BufferGeometry().setFromPoints(points);
      return { id: arc.id, geometry };
    });
  }, []);

  return (
    <group>
      {arcs.map((arc) => (
        <line key={arc.id} geometry={arc.geometry}>
          <lineBasicMaterial
            color="#35C7B8"
            transparent
            opacity={0.32}
            blending={THREE.AdditiveBlending}
            depthWrite={false}
          />
        </line>
      ))}
    </group>
  );
}
