import { useMemo, useRef } from 'react';
import { Canvas, useFrame } from '@react-three/fiber';
import * as THREE from 'three';

function ParticleNetwork({ reduced }: { reduced: boolean }) {
  const groupRef = useRef<THREE.Group>(null);
  const isMobile = typeof window !== 'undefined' && window.innerWidth < 768;
  const count = isMobile ? 90 : 180;

  const { positions, linePositions } = useMemo(() => {
    const pts: THREE.Vector3[] = [];
    const pos = new Float32Array(count * 3);
    const radius = 2.6;
    for (let i = 0; i < count; i++) {
      const phi = Math.acos(1 - (2 * (i + 0.5)) / count);
      const theta = Math.PI * (1 + Math.sqrt(5)) * i;
      const x = radius * Math.sin(phi) * Math.cos(theta);
      const y = radius * Math.sin(phi) * Math.sin(theta);
      const z = radius * Math.cos(phi);
      pts.push(new THREE.Vector3(x, y, z));
      pos[i * 3] = x;
      pos[i * 3 + 1] = y;
      pos[i * 3 + 2] = z;
    }

    const lines: number[] = [];
    for (let i = 0; i < count; i++) {
      for (let j = i + 1; j < count; j++) {
        if (pts[i].distanceTo(pts[j]) < 0.85) {
          lines.push(pts[i].x, pts[i].y, pts[i].z, pts[j].x, pts[j].y, pts[j].z);
        }
      }
    }
    return { positions: pos, linePositions: new Float32Array(lines) };
  }, [count]);

  useFrame((_state, delta) => {
    if (reduced || !groupRef.current) return;
    groupRef.current.rotation.y += delta * 0.045;
    groupRef.current.rotation.x += delta * 0.012;
  });

  return (
    <group ref={groupRef} position={[2.2, 0.2, -2.5]}>
      <mesh>
        <sphereGeometry args={[2.52, 24, 24]} />
        <meshBasicMaterial color="#0c192c" wireframe transparent opacity={0.14} />
      </mesh>
      <points>
        <bufferGeometry>
          <bufferAttribute attach="attributes-position" count={positions.length / 3} array={positions} itemSize={3} />
        </bufferGeometry>
        <pointsMaterial color="#38bdf8" size={0.045} transparent opacity={0.65} sizeAttenuation />
      </points>
      <lineSegments>
        <bufferGeometry>
          <bufferAttribute attach="attributes-position" count={linePositions.length / 3} array={linePositions} itemSize={3} />
        </bufferGeometry>
        <lineBasicMaterial color="#1d4ed8" transparent opacity={0.22} />
      </lineSegments>
    </group>
  );
}

export function GlobeBackground({ enabled, reducedMotion }: { enabled: boolean; reducedMotion: boolean }) {
  const prefersReduced =
    reducedMotion ||
    (typeof window !== 'undefined' && window.matchMedia?.('(prefers-reduced-motion: reduce)').matches);

  if (!enabled) return null;

  return (
    <div className="pointer-events-none fixed inset-0 -z-10 overflow-hidden opacity-75 no-print" aria-hidden="true">
      <Canvas camera={{ position: [0, 0, 5.2], fov: 45 }} dpr={[1, 1.5]} gl={{ alpha: true, antialias: true }}>
        <ParticleNetwork reduced={prefersReduced} />
      </Canvas>
    </div>
  );
}
