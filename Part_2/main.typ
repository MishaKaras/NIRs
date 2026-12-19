#import "@preview/modern-g7-32:0.2.0": abstract, gost, custom-title-template
#import "title-mephi.typ" as title-mephi


#show: gost.with(
  title-template: custom-title-template.from-module(title-mephi),
  ministry: [МИНИСТЕРСТВО НАУКИ И ВЫСШЕГО ОБРАЗОВАНИЯ\ РОССИЙСКОЙ ФЕДЕРАЦИИ],
  university: [Федеральное государственное автономное образовательное учреждение высшего образования «Национальный исследовательский ядерный университет «МИФИ»],
  department: [Кафедра №42 «Криптология и кибербезопасность»],
  step-number: 2,
  subject: "СИСТЕМА СБОРА, ОБРАБОТКИ И АНАЛИЗА ЦИФРОВЫХ АРТЕФАКТОВ В КОНТЕЙНЕРНЫХ СРЕДАХ ДЛЯ РАССЛЕДОВАНИЯ ИНЦИДЕНТОВ ИНФОРМАЦИОННОЙ БЕЗОПАСНОСТИ",
  manager: (name: "М. С. Карапетьянц", position: "Ассистент"),
  student: (name: "М. А. Горячев", group: "Б23-505"),
  city: "Москва",
)

#set enum(numbering: "1)")
#set text(lang: "ru", hyphenate: true)
#set par(justify: true, spacing: 0.75em)
// Сохраняем оформление введения при использовании исходного пакета 0.2.0.
#show heading.where(level: 1, body: [ВВЕДЕНИЕ]): set heading(numbering: none)
#show heading.where(level: 1, body: [ВВЕДЕНИЕ]): it => {
  pagebreak(weak: true)
  align(center, block(below: 2em, strong(it.body)))
}

// Алгоритмы представлены блок-схемами и UML-диаграммой деятельности.

// TODO: abstract.typ, terms.typ, abbreviations.typ пишутся в конце работы
#outline()

// #include "terms.typ"
// #include "abbreviations.typ"
#include "intro.typ"
#include "postanovka.typ"

#include "1chap.typ"
#include "2chap.typ"
#include "3chap.typ"
// #include "4chap.typ"
// #include "5concl.typ"

#bibliography("references.bib")

#include "6appendixes.typ"
