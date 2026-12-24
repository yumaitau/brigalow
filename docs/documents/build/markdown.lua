-- For the Markdown edition: only what GitHub and Confluence's Markdown apps both understand. No HTML, no attributes.
local text = pandoc.utils.stringify
local callouts = { note = "Note", warning = "Warning", danger = "Danger", say = "Say", good = "Good" }
local figures = 0

local function plain(img)
  return pandoc.Image(img.caption, img.src)
end

local function figure(fig)
  local images, caption = pandoc.List(), text(fig.caption.long)
  fig:walk({ Image = function(img) images:insert(img) end })
  figures = figures + 1
  local out = pandoc.List()
  for _, img in ipairs(images) do
    img.caption = { pandoc.Str(caption) }
    out:insert(pandoc.Para({ plain(img) }))
  end
  if caption ~= "" then out:insert(pandoc.Para({ pandoc.Emph({ pandoc.Str("Figure " .. figures .. ". " .. caption) }) })) end
  return out
end

local function div(d)
  for class, label in pairs(callouts) do
    if d.classes:includes(class) then
      local first = d.content[1]
      local name = { pandoc.Strong({ pandoc.Str(label .. ":") }), pandoc.Space() }
      if first and first.t == "Para" then first.content = pandoc.Inlines(name) .. first.content else d.content:insert(1, pandoc.Para(name)) end
      return pandoc.BlockQuote(d.content)
    end
  end
  return d.content
end

return {
  { Figure = figure },
  { Image = plain, Div = div, Span = function(s) return s.content end,
    Header = function(h) return pandoc.Header(h.level, h.content) end,
    CodeBlock = function(c) return pandoc.CodeBlock(c.text, { class = c.classes[1] or "" }) end,
    Table = function(t)
      t.colspecs = t.colspecs:map(function() return { pandoc.AlignDefault, nil } end)
      t.attr = pandoc.Attr()
      return t
    end },
}
