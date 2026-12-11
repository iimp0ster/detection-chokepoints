const ENTITY_TYPES = {
  process: ['Process', '<path d="M4 6h16v12H4zM8 10l2 2-2 2m4 0h4"/>'],
  process_set: ['Process set', '<path d="M5 9h13v10H5zM8 5h13v10m-12-2 2 2-2 2m4 0h2"/>'],
  file: ['File or artifact', '<path d="M7 3h7l4 4v14H7zM14 3v5h4M10 13h5m-5 4h5"/>'],
  payload: ['Payload family', '<path d="m12 4 8 4v8l-8 4-8-4V8l8-4Zm-8 4 8 4 8-4m-8 4v8"/>'],
  context: ['Delivery context', '<rect x="4" y="6" width="16" height="12" rx="2"/><path d="M8 10h8m-8 4h6"/>'],
  module: ['Loaded module', '<path d="m4 8 8-4 8 4-8 4-8-4Zm0 4 8 4 8-4M4 16l8 4 8-4"/>'],
  task: ['Task or service', '<circle cx="12" cy="12" r="8"/><path d="M12 7v5l4 2"/>'],
  network: ['Network context', '<circle cx="12" cy="5" r="2"/><circle cx="5" cy="18" r="2"/><circle cx="19" cy="18" r="2"/><path d="m11 7-5 9m7-9 5 9M7 18h10"/>'],
  application: ['Application', '<rect x="4" y="5" width="16" height="14" rx="2"/><path d="M4 9h16M8 13h8m-8 3h5"/>'],
  identity: ['Identity or session', '<circle cx="12" cy="8" r="3"/><path d="M5 19v-2a7 7 0 0 1 14 0v2z"/>'],
  api: ['API operation', '<path d="m8 6-5 6 5 6m8-12 5 6-5 6m-2-13-4 14"/>'],
  operation: ['Resource operation', '<path d="M4 6h16v12H4zM8 10h8m-8 4h8"/>'],
  resource: ['Protected resource', '<ellipse cx="12" cy="6" rx="7" ry="3"/><path d="M5 6v12c0 4 14 4 14 0V6M5 12c0 4 14 4 14 0"/>'],
  outcome: ['Outcome', '<path d="m12 3 9 9-9 9-9-9 9-9Zm0 5v5m0 3h.01"/>']
}
const RELATION_ICONS = {
  reported_process_spawn: ENTITY_TYPES.process[1],
  module_load: ENTITY_TYPES.module[1],
  injection_target: '<circle cx="12" cy="12" r="6"/><path d="M12 2v6m0 8v6M2 12h6m8 0h6"/>',
  artifact_staging: ENTITY_TYPES.file[1],
  scheduled_launch: ENTITY_TYPES.task[1],
  resource_access: ENTITY_TYPES.resource[1]
}
const SVG_NS = 'http://www.w3.org/2000/svg'
const SCALE_STEPS = [1, 1.2, 1.45, 1.75]

function element(tag, className, value) {
  const node = document.createElement(tag)
  if (className) node.className = className
  if (value) node.textContent = value
  return node
}

function vector(tag, attributes) {
  const item = document.createElementNS(SVG_NS, tag)
  for (const [name, value] of Object.entries(attributes)) item.setAttribute(name, value)
  return item
}

function readable(value) {
  return value.replaceAll('_', ' ').replace(/^./, first => first.toUpperCase())
}

function graphComponents(edges) {
  const remaining = new Set(edges)
  const components = []
  for (const start of remaining) {
    const nodes = new Set()
    const members = []
    const queue = [start]
    while (queue.length) {
      const edge = queue.shift()
      if (!remaining.delete(edge)) continue
      members.push(edge)
      for (const node of [edge.from, edge.to]) {
        if (!nodes.has(node)) queue.push(...node.links)
        nodes.add(node)
      }
    }
    components.push({nodes: [...nodes], edges: members, group: start.group})
  }
  return components
}

function layeredPositions(component, width, mobile, tree = false, compactBranches = false, lensCompact = false, terrainTraversal = false) {
  const {nodes, edges} = component
  const ranks = new Map(nodes.map(node => [node, 0]))
  const incoming = new Map(nodes.map(node => [node, edges.filter(edge => edge.to === node).length]))
  const queue = nodes.filter(node => incoming.get(node) === 0)
  while (queue.length) {
    const node = queue.shift()
    for (const edge of edges.filter(edge => edge.from === node)) {
      ranks.set(edge.to, Math.max(ranks.get(edge.to), ranks.get(node) + 1))
      incoming.set(edge.to, incoming.get(edge.to) - 1)
      if (incoming.get(edge.to) === 0) queue.push(edge.to)
    }
  }

  const layers = Array.from({length: Math.max(...ranks.values()) + 1}, () => [])
  for (const node of nodes) layers[ranks.get(node)].push(node)
  if (tree) {
    const positions = new Map()
    let y = 5
    layers.forEach((layer, rank) => {
      const x = 11 + rank * 42
      for (const node of layer) {
        positions.set(node, {x, y, w: Math.min(width - x - 8, 230), h: 52})
        y += 91
      }
    })
    return {height: y - 32, positions, labelBand: 0}
  }
  const rows = Math.max(...layers.map(layer => layer.length))
  // Multiple destinations share the row's label slots in a branched Lens.
  const vertical = mobile || (lensCompact && rows > 1)
  const padding = vertical ? 12 : 14
  const nodeHeight = vertical ? 61 : 52
  const rowPitch = 86
  const depthPitch = lensCompact ? 129 : 128
  const labelBand = !vertical && rows === 1 && (lensCompact || layers.length > 2)
    ? (lensCompact ? 64 : 30) : 0
  const innerWidth = width - padding * 2
  if (compactBranches && vertical && rows > 1) {
    const positions = new Map()
    const nodeWidth = Math.min(192, innerWidth * (lensCompact ? .7 : .76))
    const gap = 68
    const edgePadding = lensCompact ? 23 : padding
    let y = padding
    for (const layer of layers) {
      layer.forEach((node, index) => {
        const x = layer.length === 1 ? (width - nodeWidth) / 2 :
          index % 2 === 0 ? edgePadding : width - edgePadding - nodeWidth
        positions.set(node, {x, y, w: nodeWidth, h: nodeHeight})
        y += nodeHeight + gap
      })
    }
    return {height: y - gap + padding, positions, ranks, vertical, labelBand: 0, staggered: true}
  }
  const height = labelBand + padding * 2 + nodeHeight + (vertical ? (layers.length - 1) * depthPitch : (rows - 1) * rowPitch)
  const nodeWidth = vertical
    ? Math.min(230, (innerWidth - Math.max(0, rows - 1) * 9) / rows)
    : Math.min(206, (innerWidth - (layers.length - 1) * (terrainTraversal ? 61 : 75)) / layers.length)

  const positions = new Map()
  layers.forEach((layer, rank) => {
    layer.forEach((node, index) => {
      const x = vertical
        ? (width - layer.length * nodeWidth - (layer.length - 1) * 9) / 2 + index * (nodeWidth + 9)
        : padding + rank * ((innerWidth - nodeWidth) / Math.max(1, layers.length - 1))
      const y = vertical ? padding + rank * depthPitch :
        labelBand + (height - labelBand - nodeHeight - (layer.length - 1) * rowPitch) / 2 + index * rowPitch
      positions.set(node, {x, y, w: nodeWidth, h: nodeHeight})
    })
  })
  return {height, positions, ranks, vertical, labelBand}
}

function compactLinearPositions(component, width) {
  const {nodes, edges} = component
  // Keep longer labels in the standard layout. Two short nodes fit on one phone row;
  // three need room for two independently selectable connector labels.
  const minimum = nodes.length === 2 ? 242 : nodes.length === 3 ? 352 : Infinity
  if (width < minimum || edges.length !== nodes.length - 1
    || nodes.some(node => node.name.length > 32 ||
      edges.filter(edge => edge.from === node).length > 1 || edges.filter(edge => edge.to === node).length > 1)) return null
  const slots = []
  let current = nodes.find(node => !edges.some(edge => edge.to === node))
  while (current && slots.length < nodes.length) {
    slots.push(current)
    current = edges.find(edge => edge.from === current)?.to
  }
  if (slots.length !== nodes.length) return null
  const padding = 7
  const gap = 52
  const w = (width - padding * 2 - gap * (slots.length - 1)) / slots.length
  const positions = new Map(slots.map((node, index) => [node, {
    x: padding + index * (w + gap), y: 58, w, h: 86
  }]))
  return {positions, height: 151, labelBand: 58}
}

function branchLane(from, to, width, sourceOffset, targetOffset, rail) {
  const start = from.x + from.w / 2 + sourceOffset
  const end = to.x + to.w / 2 + targetOffset
  const lane = rail ?? (sourceOffset < 0 || (!sourceOffset && targetOffset < 0) ? 12 : width - 12)
  const exit = from.y + from.h
  const enter = to.y - 3
  return {
    path: `M ${start} ${exit} C ${start} ${exit + 18}, ${lane} ${exit + 12}, ${lane} ${exit + 29}
      V ${enter - 23} C ${lane} ${enter - 9}, ${end} ${enter - 16}, ${end} ${enter}`,
    x: end, y: enter - 24, ports: [[start, exit], [end, to.y]]
  }
}

const BYPASS_LABEL_SPACE = 52

function reserveBypassLanes(component, layout, width, vertical) {
  if (!layout.ranks) return new Map()
  const lanes = new Map()
  const endingAt = new Map()
  for (const edge of component.edges) {
    const targetRank = layout.ranks.get(edge.to)
    if (targetRank - layout.ranks.get(edge.from) < 2) continue
    const slot = endingAt.get(targetRank) || 0
    endingAt.set(targetRank, slot + 1)
    lanes.set(edge, {slot, rail: vertical ? width - 12 - lanes.size * 16 : layout.height + 30 + lanes.size * BYPASS_LABEL_SPACE})
  }
  if (!lanes.size) return lanes
  if (vertical) {
    const lastRail = Math.min(...[...lanes.values()].map(lane => lane.rail))
    for (const [node, box] of layout.positions) {
      const rank = layout.ranks.get(node)
      // Make room for the rail and its boundary marker beside the entire entity stack.
      box.w = Math.min(box.w, lastRail - box.x - 12)
      box.y += [...endingAt].reduce((shift, [end, count]) => end <= rank ? shift + count * BYPASS_LABEL_SPACE : shift, 0)
      box.bypassLabelsAbove = (endingAt.get(rank) || 0) * BYPASS_LABEL_SPACE
    }
  }
  layout.height += lanes.size * BYPASS_LABEL_SPACE
  return lanes
}

function bottomLane(from, to, rail) {
  const start = from.x + from.w / 2
  const end = to.x + to.w / 2
  const exit = from.y + from.h
  const entry = to.y + to.h + 3
  return {
    path: `M ${start} ${exit} V ${rail - 12} Q ${start} ${rail}, ${start + 12} ${rail}
      H ${end - 12} Q ${end} ${rail}, ${end} ${rail - 12} V ${entry}`,
    x: (start + end) / 2, y: rail, ports: [[start, exit], [end, entry - 3]]
  }
}

function connector(from, to, mobile, sourceOffset, targetOffset) {
  const x1 = mobile ? from.x + from.w / 2 + sourceOffset : from.x + from.w
  const y1 = mobile ? from.y + from.h : from.y + from.h / 2 + sourceOffset
  const x2 = mobile ? to.x + to.w / 2 + targetOffset : to.x - 3
  const y2 = mobile ? to.y - 3 : to.y + to.h / 2 + targetOffset
  const dx = (x2 - x1) * .54
  const dy = (y2 - y1) * .54
  const path = mobile
    ? `M ${x1} ${y1} C ${x1} ${y1 + dy}, ${x2} ${y2 - dy}, ${x2} ${y2}`
    : `M ${x1} ${y1} C ${x1 + dx} ${y1}, ${x2 - dx} ${y2}, ${x2} ${y2}`
  let labelOffset = .5
  if (mobile && sourceOffset) labelOffset = .9
  if (mobile && targetOffset) labelOffset = .1
  return {path, x: x1 + (x2 - x1) * labelOffset, y: (y1 + y2) / 2,
    ports: [[x1, y1], [mobile ? x2 : x2 + 3, mobile ? y2 + 3 : y2]]}
}

function ancestryConnector(from, to) {
  const x1 = from.x + 16
  const y1 = from.y + from.h - 3
  const x2 = to.x - 2
  const y2 = to.y + to.h / 2
  return {path: `M ${x1} ${y1} V ${y2 - 7} Q ${x1} ${y2} ${x1 + 7} ${y2} H ${x2}`,
    x: x1 + 70, y: y1 + 22, ports: [[x1, y1]]}
}

function positionBoundaryAnchor(line, anchor, component, lens = false) {
  const matrix = line.getScreenCTM()
  if (!matrix) return
  const masks = [...component.querySelectorAll('.behavior-connector-copy')].map(label => label.getBoundingClientRect())
  if (lens) {
    masks.push(...[...component.querySelectorAll('.behavior-node')].map(node => node.getBoundingClientRect()))
  }
  const clearance = (lens ? 8.5 : 7) * Math.hypot(matrix.a, matrix.b)
  const length = line.getTotalLength()
  const preferred = [.5, .36, .64, .22, .78, .12, .88, .05, .95]
  const fractions = lens ? [...preferred, ...Array.from({length: 49}, (_, index) => (index + 1) / 50)] : preferred
  for (const ratio of fractions) {
    const point = line.getPointAtLength(length * ratio)
    const screen = new DOMPoint(point.x, point.y).matrixTransform(matrix)
    const overlaps = masks.some(box => screen.x > box.left - clearance && screen.x < box.right + clearance &&
      screen.y > box.top - clearance && screen.y < box.bottom + clearance)
    if (!overlaps) {
      anchor.setAttribute('transform', `translate(${point.x} ${point.y})`)
      return
    }
  }
  const point = line.getPointAtLength(length * .06)
  anchor.setAttribute('transform', `translate(${point.x} ${point.y})`)
}

function spaceTerrain(layout, width) {
  for (const [node, box] of layout.positions) {
    box.y += 26 + (layout.vertical ? layout.ranks.get(node) * 9 : 0)
    box.h = layout.vertical ? 76 : 86
    if (layout.vertical) {
      box.x = 15
      box.w = Math.min(224, Math.floor(width * .57))
    }
  }
  layout.height = Math.max(...[...layout.positions.values()].map(box => box.y + box.h)) + 14
}

function drawTerrainBoundaries(body, positions) {
  const boundaries = new Map()
  for (const [node, box] of positions) {
    if (!node.boundary) continue
    if (!boundaries.has(node.boundary)) boundaries.set(node.boundary, [])
    boundaries.get(node.boundary).push(box)
  }
  for (const [label, boxes] of boundaries) {
    const left = Math.min(...boxes.map(box => box.x)) - 5
    const top = Math.min(...boxes.map(box => box.y)) - 20
    const right = Math.max(...boxes.map(box => box.x + box.w)) + 5
    const bottom = Math.max(...boxes.map(box => box.y + box.h)) + 5
    const boundary = element('div', 'terrain-boundary', label)
    boundary.setAttribute('aria-hidden', 'true')
    boundary.style.cssText = `left:${left}px;top:${top}px;width:${right - left}px;height:${bottom - top}px`
    body.append(boundary)
  }
}

function renderComponent(component, graphWidth, mobile, options, renderedNodes, renderedEdges) {
  const {tree = false, namespace, onEdge, onNode, relationshipTargets = false, lensCompact = false, terrainTraversal = false} = options
  const section = element('section', 'behavior-component')
  section.setAttribute('aria-label', component.group.heading)
  section.dataset.componentStart = component.edges[0].index
  section.append(element('h4', 'behavior-component-title', component.group.heading))
  const body = element('div', 'behavior-component-body')
  const sparseReport = component.group.id.startsWith('reported-native:') && component.nodes.length === 2 && component.edges.length === 1
  const compact = (mobile || sparseReport) && lensCompact && !terrainTraversal
    ? compactLinearPositions(component, graphWidth) : null
  if (compact) section.classList.add('lens-compact-linear')
  const layout = compact || layeredPositions(component, graphWidth, mobile, tree,
    relationshipTargets && graphWidth < 410, lensCompact, terrainTraversal)
  if (options.terrainSpacing && !sparseReport) {
    // Give long relationship labels independent room between the same entity boxes.
    for (const box of layout.positions.values()) box.y = box.y * 1.8 + 48
    layout.height = layout.height * 1.8 + 72
  }
  if (terrainTraversal) {
    spaceTerrain(layout, graphWidth)
    if (!layout.vertical) section.classList.add("terrain-horizontal")
  }
  const {vertical = false} = layout
  const lanes = lensCompact ? reserveBypassLanes(component, layout, graphWidth, vertical) : new Map()
  const {positions, height, labelBand, staggered} = layout
  body.style.height = `${height}px`
  if (terrainTraversal) drawTerrainBoundaries(body, positions)
  const svg = vector('svg', {viewBox: `0 0 ${graphWidth} ${height}`, width: graphWidth, height, 'aria-hidden': 'true'})
  const defs = vector('defs', {})
  const id = `${namespace}-${component.edges[0].index}`
  for (const state of new Set(['reported', 'contextual', 'unresolved', ...component.edges.map(edge => edge.state)])) {
    const marker = vector('marker', {id: `arrow-${id}-${state}`, markerWidth: 8, markerHeight: 8, refX: 6, refY: 4, orient: 'auto', markerUnits: 'userSpaceOnUse'})
    marker.append(vector('path', {d: terrainTraversal ? 'M0 0L7 4L0 8Z' : 'M1 1L6 4L1 7',
      class: `behavior-arrow behavior-state-${state}`}))
    defs.append(marker)
  }
  svg.append(defs)
  body.append(svg)
  for (const node of component.nodes) {
    const box = positions.get(node)
    const related = node.links.filter(edge => component.edges.includes(edge))
    const states = [...new Set(related.map(edge => edge.state))]
    const state = states.length === 1 ? states[0] : 'mixed'
    const [defaultLabel, icon] = ENTITY_TYPES[node.type]
    const typeLabel = node.typeLabel || defaultLabel
    const button = element('button', `behavior-node behavior-type-${node.type} behavior-state-${state}`)
    button.type = 'button'
    button.dataset.nodeId = node.id
    button.dataset.nodeType = node.type
    const boundaryLabel = node.boundary ? `${node.boundary}. ` : ''
    button.setAttribute('aria-label', `${node.name}. ${boundaryLabel}${typeLabel}. Linked evidence: ${states.map(readable).join(', ')}.`)
    button.title = node.name
    button.style.cssText = `left:${box.x}px;top:${box.y}px;width:${box.w}px;height:${box.h}px`
    const sign = element('span', 'behavior-icon')
    sign.setAttribute('aria-hidden', 'true')
    sign.innerHTML = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round">${icon}</svg>`
    const content = element('span', 'behavior-node-content')
    const type = terrainTraversal || state === 'reported' ? typeLabel : `${typeLabel} · ${readable(state)}`
    const name = element('strong', '', node.name)
    const caption = element('small', '', type)
    if (terrainTraversal) content.append(caption, name)
    else content.append(name, caption)
    button.append(sign, content)
    button.addEventListener('click', () => onNode(node, related))
    body.append(button)
    renderedNodes.set(node, button)
  }

  for (const edge of component.edges) {
    const siblings = component.edges.filter(item => item.from === edge.from)
    const incoming = component.edges.filter(item => item.to === edge.to)
    const offset = list => {
      const ordered = vertical && lanes.size
        ? [...list].sort((a, b) => (lanes.get(a)?.rail ?? 0) - (lanes.get(b)?.rail ?? 0)) : list
      return (ordered.indexOf(edge) - (ordered.length - 1) / 2) * 15
    }
    const from = positions.get(edge.from)
    const to = positions.get(edge.to)
    const bypass = lanes.get(edge)
    const spansBranchRows = lensCompact && staggered && to.y - from.y > 175
    const {path, x, y, ports: coordinates} = tree ? ancestryConnector(from, to) :
      bypass && !vertical ? bottomLane(from, to, bypass.rail) :
        (bypass || spansBranchRows) ? branchLane(from, to, graphWidth, offset(siblings), offset(incoming), bypass?.rail) :
          connector(from, to, vertical, offset(siblings), offset(incoming))
    const line = vector('path', {d: path, class: `behavior-connector behavior-state-${edge.state}`,
      'marker-end': `url(#arrow-${id}-${edge.state})`})
    const ports = vector('g', {class: `behavior-ports behavior-state-${edge.state}`})
    for (const [cx, cy] of coordinates) {
      ports.append(vector('circle', {cx, cy, r: 2}))
    }
    svg.append(line, ports)
    if (relationshipTargets) {
      const hit = vector('path', {d: path, class: 'behavior-connector-target'})
      hit.addEventListener('click', () => {
        button.focus({preventScroll: true})
        onEdge(edge)
      })
      svg.append(hit)
    }
    const button = element('button', `behavior-connector-label behavior-state-${edge.state}`)
    button.type = 'button'
    button.dataset.graphEdge = String(edge.index)
    if (edge.id) button.dataset.edgeId = edge.id
    button.dataset.edgeKind = edge.kind
    button.dataset.edgeState = edge.state
    const name = `${edge.from.name} to ${edge.to.name}. ${readable(edge.kind)}. ${readable(edge.state)}.`
    button.setAttribute('aria-label', name)
    let labelX = x
    let labelY = labelBand ? (compact ? 22 : 18) : y
    if (staggered && siblings.length > 1) {
      labelX = to.x + to.w / 2
      labelY = to.y - (lensCompact ? 25 : 30)
    } else if (staggered && incoming.length > 1) {
      labelX = from.x + from.w / 2
      labelY = from.y + from.h + (lensCompact ? 25 : 30)
    }
    if (terrainTraversal && vertical) {
      const labelWidth = Math.min(170, graphWidth - Math.max(from.x + from.w, to.x + to.w) - 12)
      labelX = graphWidth - labelWidth / 2 - 3
      labelY = y
      button.style.width = `${labelWidth}px`
      button.style.maxWidth = `${labelWidth}px`
    } else if (lensCompact && vertical) {
      labelY = to.y - (bypass ? (bypass.slot + .5) * BYPASS_LABEL_SPACE : (to.bypassLabelsAbove || 0) + 27)
      const laneCount = (bypass || staggered) ? 1 : component.nodes.filter(node => layout.ranks.get(node) === layout.ranks.get(edge.to)).length
      const labelWidth = Math.min(140, graphWidth / laneCount - 12)
      labelX = bypass ? bypass.rail - labelWidth / 2 - 6 :
        siblings.length > 1 ? to.x + to.w / 2 : labelX
      labelX = Math.max(labelWidth / 2 + 3, Math.min(graphWidth - labelWidth / 2 - 3, labelX))
      button.style.width = labelWidth + 'px'
      button.style.maxWidth = labelWidth + 'px'
    } else if (lensCompact && bypass) {
      labelY = y
    } else if (lensCompact && labelBand) {
      labelY = labelBand / 2
      button.style.width = compact ? '108px' : '126px'
    }
    button.style.left = labelX + 'px'
    button.style.top = labelY + 'px'
    if (compact) {
      button.style.maxWidth = '108px'
    } else if (!lensCompact && !tree && mobile && (siblings.length > 1 || incoming.length > 1)) {
      button.style.maxWidth = `${Math.min(from.w,to.w) - 8}px`
    } else if (!tree && !vertical && !labelBand && !bypass) {
      button.style.maxWidth = `${Math.min(126,to.x - from.x - from.w - 6)}px`
    }
    if (labelBand && !bypass) {
      const leaderStart = lensCompact ? labelBand - 5 : 35
      svg.append(vector('path', {d: `M ${x} ${leaderStart} V ${y}`, class: 'behavior-label-leader'}))
    }
    const anchor = vector('g', {class: `behavior-boundary-anchor behavior-state-${edge.state}`,
      'data-sensor-edge': edge.index})
    anchor.append(vector('path', {d: 'M0 -6L6 0L0 6L-6 0Z'}))
    svg.append(anchor)
    const label = element('strong', 'behavior-connector-name')
    if (RELATION_ICONS[edge.kind]) {
      const sign = element('span', 'behavior-relation-icon')
      sign.setAttribute('aria-hidden', 'true')
      sign.innerHTML = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">${RELATION_ICONS[edge.kind]}</svg>`
      label.append(sign)
    }
    label.append(element('span', lensCompact ? 'lens-relationship-name' : '', edge.label))
    const status = element('small', '', readable(edge.state))
    const cue = element('span', 'behavior-boundary-cue')
    cue.setAttribute('aria-hidden', 'true')
    cue.hidden = true
    status.append(cue)
    const copy = element('span', 'behavior-connector-copy')
    copy.append(label, status)
    button.append(copy)
    button.addEventListener('click', () => onEdge(edge))
    body.append(button)
    renderedEdges.set(edge, {line, ports, button, name, anchor, cue, status})
  }
  section.append(body)
  return section
}


// Rendering owns geometry and DOM controls. Callers own selection and evidence.
export function drawGraphCanvas(canvas, viewport, edges, options) {
  const width = viewport.clientWidth
  if (!width) return null
  const graphWidth = Math.floor(width - 26)
  const zoom = SCALE_STEPS[options.scale || 0]
  const groups = graphComponents(edges)
  if (options.preferredGroup) {
    groups.sort((a, b) => Number(b.group === options.preferredGroup) - Number(a.group === options.preferredGroup))
  }
  const topology = element('div', 'behavior-topology')
  topology.style.width = width + 'px'
  topology.style.transform = 'scale(' + zoom + ')'
  canvas.style.width = width * zoom + 'px'
  const nodes = new Map()
  const relationships = new Map()
  topology.append(...groups.map(component => {
    const narrowAt = options.terrainTraversal ? Math.max(540, component.nodes.length * 145 + 26) :
      options.relationshipTargets && component.nodes.length === 2 ? 415 : 610
    return renderComponent(component, graphWidth, width < narrowAt, options, nodes, relationships)
  }))
  canvas.replaceChildren(topology)
  canvas.style.height = topology.offsetHeight * zoom + 'px'
  return {width, groups, nodes, relationships}
}

export function scrollToGraphGroup(viewport, target) {
  viewport.scrollTop += target.getBoundingClientRect().top - viewport.getBoundingClientRect().top
}

export {ENTITY_TYPES, SCALE_STEPS, element, readable, graphComponents, layeredPositions, positionBoundaryAnchor, reserveBypassLanes}
