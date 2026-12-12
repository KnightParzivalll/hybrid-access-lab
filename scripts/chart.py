"""График задержек досрочного отзыва для отчёта."""

import math
from xml.etree import ElementTree as ET


def save_chart(delays, path):
    chart = ET.Element(
        "svg",
        xmlns="http://www.w3.org/2000/svg",
        viewBox="0 0 960 370",
        width="960",
        height="370",
        style="background:white",
    )

    def label(x, y, value, anchor="middle"):
        ET.SubElement(
            chart,
            "text",
            x=str(x),
            y=str(y),
            fill="#202020",
            attrib={
                "text-anchor": anchor,
                "font-size": "18",
                "font-family": "Liberation Serif, serif",
            },
        ).text = str(value)

    ET.SubElement(chart, "rect", width="960", height="370", fill="white")
    label(18, 22, "Задержка, мс", "start")
    maximum = max(200, 200 * math.ceil(max(delays) / 200))
    for tick in range(0, maximum + 1, 200):
        y = 302 - 245 * tick / maximum
        ET.SubElement(
            chart, "line", x1="58", x2="944", y1=str(y), y2=str(y), stroke="#bbb"
        )
        label(49, y + 6, tick, "end")
    for number, delay in enumerate(delays, 1):
        x = 58 + (number - 0.5) * 886 / len(delays)
        height = delay / maximum * 245
        ET.SubElement(
            chart,
            "rect",
            x=str(x - 18),
            y=str(302 - height),
            width="36",
            height=str(height),
            fill="#4a6379",
        )
        label(x, 294 - height, f"{delay:.1f}".replace(".", ","))
        label(x, 328, number)
    label(501, 357, "Номер опыта")
    ET.ElementTree(chart).write(path, encoding="utf-8", xml_declaration=True)
