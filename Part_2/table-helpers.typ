// Строка над повторённой головкой многостраничной таблицы.
// На первой странице она пуста, на следующих содержит номер таблицы.
#let continuation(label, columns) = table.cell(
  colspan: columns,
  inset: 0pt,
  stroke: none,
)[#context {
  if counter(page).get() != counter(page).at(label) {
    block(width: 100%, height: 1.6em, above: 0pt, below: 0pt)[
      #set par(first-line-indent: 0pt)
      #align(left)[Продолжение таблицы #ref(label)]
    ]
  }
}]
