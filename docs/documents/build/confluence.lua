-- For the Confluence edition. Its importer keeps headings, plain lists, tables and pictures, so everything becomes one of those.
local text = pandoc.utils.stringify
local callouts = { note = "Note", warning = "Warning", danger = "Danger", say = "Say", good = "Good" }
local figures = 0

-- A picture, then its caption as an ordinary line.
local function figure(fig)
  local images = {}
  fig:walk({ Image = function(img) table.insert(images, img) end })
  figures = figures + 1
  local caption = text(fig.caption.long)
  local blocks = {}
  for _, img in ipairs(images) do
    img.attributes = { width = "16.5cm" }
    if #img.caption == 0 then img.caption = { pandoc.Str(caption) } end
    table.insert(blocks, pandoc.Para({ img }))
  end
  if caption ~= "" then table.insert(blocks, pandoc.Para({ pandoc.Emph({ pandoc.Str("Figure " .. figures .. ". " .. caption) }) })) end
  return blocks
end

local function box(kind, blocks)
  return pandoc.Div(blocks, { ["custom-style"] = "Box " .. kind })
end

-- Every paragraph and list inside a note, as paragraphs. Code keeps its own box.
local function flat(blocks, kind, label)
  local out, first = pandoc.List(), true
  local function add(inlines)
    if first then
      inlines = pandoc.Inlines({ pandoc.Strong({ pandoc.Str(label .. ":") }), pandoc.Space() }) .. inlines
      first = false
    end
    out:insert(box(kind, { pandoc.Para(inlines) }))
  end
  for _, b in ipairs(blocks) do
    if b.t == "Para" or b.t == "Plain" then add(b.content)
    elseif b.t == "BulletList" then
      for _, item in ipairs(b.content) do
        for _, p in ipairs(item) do if p.content then add(pandoc.Inlines({ pandoc.Str("• ") }) .. p.content) end end
      end
    else out:insert(b) end
  end
  return out
end

-- A step with code, a table or a picture under it, or a list that carries on from an earlier one. An importer would start
-- counting again at each of those, so the number is written as words.
local function interrupted(list)
  if list.listAttributes.start ~= 1 then return true end
  for _, item in ipairs(list.content) do
    for i, b in ipairs(item) do
      if b.t ~= "Plain" and b.t ~= "Para" then return true end
    end
  end
  return false
end

function Pandoc(doc)
  local function convert(blocks)
    local out = pandoc.List()
    for _, b in ipairs(blocks) do
      if b.t == "Figure" then out:extend(figure(b))
      elseif b.t == "Div" then
        local kind
        for k in pairs(callouts) do if b.classes:includes(k) then kind = k end end
        if kind then out:extend(flat(b.content, kind, callouts[kind])) else out:extend(convert(b.content)) end
      elseif b.t == "OrderedList" and interrupted(b) then
        for i, item in ipairs(b.content) do
          local n = b.listAttributes.start + i - 1
          local inner = convert(item)
          if inner[1] and (inner[1].t == "Plain" or inner[1].t == "Para") then
            inner[1] = pandoc.Para(pandoc.Inlines({ pandoc.Strong({ pandoc.Str(n .. ".") }), pandoc.Space() }) .. inner[1].content)
          else
            inner:insert(1, pandoc.Para({ pandoc.Strong({ pandoc.Str(n .. ".") }) }))
          end
          out:extend(inner)
        end
      elseif b.t == "Table" then
        -- The card at the top of each procedure has an empty heading for its second column.
        local head = b.head.rows[1]
        if head and #head.cells == 2 and text(head.cells[2].contents) == "" then
          b.head = pandoc.TableHead()
          for _, body in ipairs(b.bodies) do
            for _, row in ipairs(body.body) do
              row.cells[1].contents = { pandoc.Plain({ pandoc.Strong({ pandoc.Str(text(row.cells[1].contents)) }) }) }
            end
          end
        end
        b.colspecs = b.colspecs:map(function(c) return { pandoc.AlignLeft, nil } end)
        out:insert(b)
      else out:insert(b) end
    end
    return out
  end
  doc.blocks = convert(doc.blocks)
  return doc
end
