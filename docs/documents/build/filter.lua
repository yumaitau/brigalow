-- Shared by the PDF and Word editions, so captions, numbers and column widths always match.
local word = FORMAT:match("docx") ~= nil
local text = pandoc.utils.stringify
local figures, tables = 0, 0
local callouts = { note = "Note", warning = "Warning", danger = "Danger", say = "Say", good = "Good" }

local function numbered(caption, kind, n)
  local label = kind .. " " .. n .. ". "
  local first = caption.long[1]
  if not first then return end
  first.content:insert(1, word and pandoc.Strong(label) or pandoc.Span(label, { class = "numbered" }))
end

function Figure(fig)
  if #text(fig.caption.long) == 0 then return nil end
  figures = figures + 1
  numbered(fig.caption, "Figure", figures)
  -- Walking makes a copy, so the classes go on afterwards.
  local classes = pandoc.List()
  local out = fig:walk({ Image = function(img)
    if img.src:match("/?images/") or img.src:match("/?proof/") then classes:insert("shot") end
    if img.classes:includes("part") then classes:insert("part") end
    if word and not img.attributes.width then
      img.attributes.width = img.classes:includes("part") and "12cm" or "17.2cm"
    end
    return img
  end })
  out.classes = classes
  return out
end

-- Longer columns get more room. No column is narrower than its longest word needs.
function Table(tbl)
  local n = #tbl.colspecs
  local total, longest, rows = {}, {}, 0
  local function measure(row)
    rows = rows + 1
    for i, cell in ipairs(row.cells) do
      local s = text(cell.contents)
      total[i] = (total[i] or 0) + math.min(utf8.len(s) or #s, 170)
      -- Short cells stay on one line. In longer ones, the longest word has to fit.
      if #s <= 12 then longest[i] = math.max(longest[i] or 0, #s) end
      for w in s:gmatch("%S+") do longest[i] = math.max(longest[i] or 0, math.min(#w, 26)) end
    end
  end
  for _, r in ipairs(tbl.head.rows) do measure(r) end
  for _, b in ipairs(tbl.bodies) do for _, r in ipairs(b.body) do measure(r) end end
  local share, sum = {}, 0
  for i = 1, n do
    share[i] = math.max((longest[i] or 1) * 1.15 + 3, 3.4 * ((total[i] or 1) / rows) ^ 0.72)
    sum = sum + share[i]
  end
  for i = 1, n do tbl.colspecs[i] = { tbl.colspecs[i][1], share[i] / sum } end
  if rows <= 9 then tbl.classes:insert("whole") end
  if #text(tbl.caption.long) > 0 then
    tables = tables + 1
    numbered(tbl.caption, "Table", tables)
  end
  return tbl
end

-- Keep a line that introduces something on the same page as what it introduces.
local function leads(blocks)
  for i, b in ipairs(blocks) do
    local after = blocks[i + 1]
    if b.t == "Para" and after and after.t ~= "Header" then
      local s = text(b.content)
      local heading = #b.content == 1 and b.content[1].t == "Strong"
      if s:match(":$") or heading then
        blocks[i] = pandoc.Div({ b }, word and { ["custom-style"] = "Lead" } or { class = "lead" })
      end
    end
  end
  return blocks
end
Blocks = leads

-- Test names such as AT-KEY-03 stay in one piece.
function Str(s)
  local a, b, c, rest = s.text:match("^(AT)%-(%u+)%-(%d+)(%p*)$")
  if not a then return nil end
  if not word then return pandoc.Span({ s }, { class = "keep" }) end
  local join = "</w:t></w:r><w:r><w:noBreakHyphen/></w:r><w:r><w:t>"
  return pandoc.RawInline("openxml", "<w:r><w:t>" .. a .. join .. b .. join .. c .. rest .. "</w:t></w:r>")
end

-- Pictures inside a list have less room.
local function smaller(list)
  if not word then return nil end
  return list:walk({ Image = function(img)
    if not img.classes:includes("part") and not img.attributes.width then img.attributes.width = "15.8cm" end
    return img
  end })
end
OrderedList, BulletList = smaller, smaller

function Div(div)
  if not word then return nil end
  for class, style in pairs(callouts) do
    if div.classes:includes(class) then
      div.attributes["custom-style"] = style
      return div
    end
  end
end
