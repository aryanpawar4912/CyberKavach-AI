import React, { useRef, useMemo, useEffect } from 'react';
import { EARTH_RADIUS, createEarthTexture } from './globeUtils';

export default function EarthMesh() {
  const meshRef = useRef();
  const texture = useMemo(() => createEarthTexture(), []);

  useEffect(() => {
    return () => {
      if (texture) {
        texture.dispose();
      }
    };
  }, [texture]);

  return (
    <mesh ref={meshRef}>
      <sphereGeometry args={[EARTH_RADIUS, 64, 64]} />
      <meshStandardMaterial
        map={texture}
        roughness={0.72}
        metalness={0.15}
        emissive="#0d241d"
        emissiveIntensity={0.45}
      />
    </mesh>
  );
}
