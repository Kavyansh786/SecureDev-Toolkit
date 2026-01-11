import React, { useEffect, useRef } from 'react'

// Animated particle network background with subtle glow
export default function FluidBackground() {
  const canvasRef = useRef(null)
  const animationRef = useRef(null)
  const resizeObserverRef = useRef(null)

  useEffect(() => {
    const canvas = canvasRef.current
    if (!canvas) return
    const ctx = canvas.getContext('2d')

    const DPR = Math.min(window.devicePixelRatio || 1, 2)

    function resize() {
      const { innerWidth: w, innerHeight: h } = window
      canvas.width = Math.floor(w * DPR)
      canvas.height = Math.floor(h * DPR)
      canvas.style.width = w + 'px'
      canvas.style.height = h + 'px'
      ctx.setTransform(DPR, 0, 0, DPR, 0, 0)
    }

    resize()

    const PARTICLE_COUNT = Math.min(100, Math.floor((window.innerWidth * window.innerHeight) / 16000))
    const MAX_DISTANCE = 140

    const palette = [
      '#0ea5e9', // sky-500
      '#22d3ee', // cyan-400
      '#14b8a6', // teal-500
      '#60a5fa'  // blue-400
    ]

    const particles = Array.from({ length: PARTICLE_COUNT }, () => ({
      x: Math.random() * window.innerWidth,
      y: Math.random() * window.innerHeight,
      vx: (Math.random() - 0.5) * 0.6,
      vy: (Math.random() - 0.5) * 0.6,
      r: 1.2 + Math.random() * 1.8,
      c: palette[Math.floor(Math.random() * palette.length)]
    }))

    // Mouse interactivity
    const mouse = { x: -9999, y: -9999 }
    function onMouseMove(e) {
      mouse.x = e.clientX
      mouse.y = e.clientY
    }
    function onMouseLeave() {
      mouse.x = -9999
      mouse.y = -9999
    }
    window.addEventListener('mousemove', onMouseMove)
    window.addEventListener('mouseleave', onMouseLeave)

    function step() {
      ctx.clearRect(0, 0, canvas.width, canvas.height)

      // Draw soft radial gradient backdrop for a fluid glow feel
      const grad = ctx.createRadialGradient(
        canvas.width / (2 * DPR), canvas.height / (2 * DPR), 50,
        canvas.width / (2 * DPR), canvas.height / (2 * DPR), Math.max(canvas.width, canvas.height) / DPR
      )
      grad.addColorStop(0, 'rgba(13, 148, 136, 0.08)') // teal-600
      grad.addColorStop(1, 'rgba(2, 6, 23, 0.0)') // slate-950 transparent
      ctx.fillStyle = grad
      ctx.fillRect(0, 0, canvas.width, canvas.height)

      // Update + draw particles
      for (const p of particles) {
        p.x += p.vx
        p.y += p.vy

        // Soft wrap around edges
        if (p.x < -20) p.x = window.innerWidth + 20
        if (p.x > window.innerWidth + 20) p.x = -20
        if (p.y < -20) p.y = window.innerHeight + 20
        if (p.y > window.innerHeight + 20) p.y = -20

        // Mouse repulsion for techy feel
        const dx = p.x - mouse.x
        const dy = p.y - mouse.y
        const d2 = dx * dx + dy * dy
        if (d2 < 120 * 120) {
          const d = Math.sqrt(d2) || 1
          p.x += (dx / d) * 0.6
          p.y += (dy / d) * 0.6
        }

        // Draw particle
        ctx.beginPath()
        ctx.fillStyle = p.c
        ctx.globalAlpha = 0.8
        ctx.arc(p.x, p.y, p.r, 0, Math.PI * 2)
        ctx.fill()
      }

      // Draw connecting lines
      ctx.globalAlpha = 0.35
      for (let i = 0; i < particles.length; i++) {
        for (let j = i + 1; j < particles.length; j++) {
          const a = particles[i]
          const b = particles[j]
          const dx = a.x - b.x
          const dy = a.y - b.y
          const dist = Math.hypot(dx, dy)
          if (dist < MAX_DISTANCE) {
            const t = 1 - dist / MAX_DISTANCE
            ctx.lineWidth = Math.max(0.5, t)
            ctx.strokeStyle = '#22d3ee'
            ctx.beginPath()
            ctx.moveTo(a.x, a.y)
            ctx.lineTo(b.x, b.y)
            ctx.stroke()
          }
        }
      }

      animationRef.current = requestAnimationFrame(step)
    }

    animationRef.current = requestAnimationFrame(step)

    function handleResize() {
      resize()
    }
    window.addEventListener('resize', handleResize)

    return () => {
      window.removeEventListener('resize', handleResize)
      window.removeEventListener('mousemove', onMouseMove)
      window.removeEventListener('mouseleave', onMouseLeave)
      if (animationRef.current) cancelAnimationFrame(animationRef.current)
    }
  }, [])

  return (
    <canvas
      ref={canvasRef}
      style={{
        position: 'fixed',
        inset: 0,
        width: '100vw',
        height: '100vh',
        zIndex: 0,
        background: 'linear-gradient(180deg, #0b1220 0%, #0a0f1a 100%)' // dark tech base
      }}
      aria-hidden="true"
    />
  )
}
