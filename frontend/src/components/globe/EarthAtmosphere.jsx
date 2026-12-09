import React from 'react';
import * as THREE from 'three';
import { EARTH_RADIUS } from './globeUtils';

export default function EarthAtmosphere() {
  return (
    <>
      {/* Inner subtle glow layer */}
      <mesh>
        <sphereGeometry args={[EARTH_RADIUS * 1.015, 48, 48]} />
        <meshBasicMaterial
          color="#19E6A0"
          transparent
          opacity={0.06}
          side={THREE.BackSide}
          blending={THREE.AdditiveBlending}
          depthWrite={false}
        />
      </mesh>

      {/* Outer halo layer */}
      <mesh>
        <sphereGeometry args={[EARTH_RADIUS * 1.045, 48, 48]} />
        <meshBasicMaterial
          color="#35C7B8"
          transparent
          opacity={0.04}
          side={THREE.BackSide}
          blending={THREE.AdditiveBlending}
          depthWrite={false}
        />
      </mesh>
    </>
  );
}
