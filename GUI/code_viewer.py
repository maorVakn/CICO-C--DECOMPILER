import flet as ft
import constants as c


class CodeDisplay(ft.Container):
    def __init__(self):
        super().__init__()
        self.bgcolor = c.CODE_BLOCK_GREY
        self.padding = 15
        self.expand = True
        self.border_radius = 10

        self._raw_code = ""

        self.text_control = ft.Text(
            value="// Select a file to decompile...",
            font_family="Consolas",
            size=15,
            selectable=True
        )

        self.content = ft.Column(
            controls=[self.text_control],
            scroll=ft.ScrollMode.ALWAYS
        )

    def get_raw_code(self):
        return self._raw_code

    def update_content(self, text, is_error=False):
        self._raw_code = text if not is_error else ""
        self.text_control.value = None
        if is_error:
            self.text_control.spans = [
                ft.TextSpan(text=text, style=ft.TextStyle(color=ft.Colors.RED_400))
            ]
        else:
            new_spans = []
            lines = text.split("\n")
            for line in lines:
                parts = line.split(" ")
                for part in parts:
                    clean = part.strip("(){}[];,.")
                    color = c.LANGUAGE_KEYWORD_BLUE if clean in c.C_SHARP_KEYWORDS else c.TEXT_WHITE
                    new_spans.append(ft.TextSpan(text=part + " ", style=ft.TextStyle(color=color)))
                new_spans.append(ft.TextSpan(text="\n"))
            self.text_control.spans = new_spans
        self.update()
