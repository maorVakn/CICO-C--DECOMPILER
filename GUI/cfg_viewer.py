import flet as ft
import urllib.request
import json
import re
import os
import tempfile
import shutil
import asyncio

QUICKCHART_URL = "https://quickchart.io/graphviz"


def sanitize_dot_string(raw: str) -> str:
    def clean_label(match):
        prefix = match.group(1)
        content = match.group(2)
        suffix = match.group(3)
        content = re.sub(r'[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]', '', content)
        content = re.sub(r'\\(?![lnrtL\\"{}|<>])', r'\\\\', content)
        return f'{prefix}{content}{suffix}'
    return re.sub(r'(label\s*=\s*")(.*?)(")', clean_label, raw, flags=re.DOTALL)


def split_dot_graphs(dot_source: str) -> list:
    graphs = []
    pattern = re.compile(r'((?:strict\s+)?(?:digraph|graph)\s*\w*\s*\{)', re.IGNORECASE)
    starts = [m.start() for m in pattern.finditer(dot_source)]
    if not starts:
        return [dot_source]
    for start in starts:
        depth, pos, end = 0, start, len(dot_source)
        while pos < len(dot_source):
            if dot_source[pos] == '{':
                depth += 1
            elif dot_source[pos] == '}':
                depth -= 1
                if depth == 0:
                    end = pos + 1
                    break
            pos += 1
        graphs.append(dot_source[start:end].strip())
    return graphs if graphs else [dot_source]


def render_cfg_via_api(dot_source: str):
    try:
        payload = json.dumps({
            "graph": dot_source,
            "layout": "dot",
            "format": "png",
            "width": 2400,
            "height": 1800,
        }).encode("utf-8")
        req = urllib.request.Request(
            QUICKCHART_URL,
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST"
        )
        with urllib.request.urlopen(req, timeout=30) as response:
            png_bytes = response.read()
        tmp_dir = tempfile.mkdtemp()
        png_path = os.path.join(tmp_dir, "cfg.png")
        with open(png_path, "wb") as f:
            f.write(png_bytes)
        return png_path
    except Exception as e:
        print(f"[CFGViewer] API error: {e}")
        return None


class CFGDisplay(ft.Container):
    def __init__(self):
        super().__init__()
        self.expand = True
        self.bgcolor = "#1A1A1A"
        self.border_radius = 10
        self.padding = 10

        self._graphs = []
        self._current_index = 0
        self._current_png = ""
        self._page = None

        self._status_text = ft.Text(
            "// No CFG available yet.",
            italic=True, color="grey500", size=13,
        )

        self._spinner = ft.ProgressRing(
            width=30, height=30, stroke_width=3,
            color="#BB86FC", visible=False,
        )

        self._image_control = ft.Image(
            src="", visible=False, expand=True, width=900, height=650,
        )

        self._fs_image = ft.Image(src="", visible=True, expand=True)
        self._fs_overlay = ft.Container(
            visible=False, expand=True, bgcolor="#000000",
            content=ft.Stack(controls=[
                ft.Container(content=self._fs_image, expand=True,
                             on_click=lambda _: self._close_fullscreen()),
                ft.Container(
                    content=ft.Text("Click anywhere to close", color="grey400", size=12, italic=True),
                    bottom=10, right=10,
                ),
            ], expand=True),
        )

        self._hint_text = ft.Text(
            "Double-click image to fullscreen",
            size=11, italic=True, color="grey600", visible=False,
        )

        self._save_btn = ft.ElevatedButton(
            "💾  Save Image",
            on_click=self._save_image_clicked,
            bgcolor="grey700", color="white", visible=False,
        )
        self._save_status = ft.Text("", size=10, italic=True, color="grey400")

        self._selector_row = ft.Row(
            controls=[], visible=False, wrap=True, spacing=4,
        )

        self._graph_count_text = ft.Text("", size=11, italic=True, color="grey400")

        self._image_gesture = ft.GestureDetector(
            content=self._image_control,
            on_double_tap=lambda _: self._open_fullscreen(),
        )

        self.content = ft.Stack(
            controls=[
                ft.Column(
                    controls=[
                        ft.Row([self._graph_count_text], spacing=8),
                        self._selector_row,
                        ft.Row([self._status_text, self._spinner], spacing=10),
                        self._image_gesture,
                        self._hint_text,
                    ],
                    expand=True,
                    scroll=ft.ScrollMode.AUTO,
                ),
                self._fs_overlay,
            ],
            expand=True,
        )

    def update_cfg(self, raw_dot: str):
        if not raw_dot or not raw_dot.strip():
            self._show_status("// No CFG data received.")
            return
        clean_dot = sanitize_dot_string(raw_dot)
        self._graphs = split_dot_graphs(clean_dot)
        total = len(self._graphs)

        if total > 1:
            self._graph_count_text.value = f"{total} CFGs — select:"
            self._selector_row.controls = [
                ft.ElevatedButton(
                    str(i + 1),
                    on_click=lambda _, i=i: self._page.run_task(self._render_graph, i),
                    bgcolor="grey700", color="white",
                )
                for i in range(total)
            ]
            self._selector_row.visible = True
        else:
            self._graph_count_text.value = ""
            self._selector_row.visible = False

        if self._page:
            self._page.run_task(self._render_graph, 0)

    async def _render_graph(self, index: int):
        print(f"[CFG] _render_graph called with index={index}")
        self._current_index = index
        # Highlight active button
        for i, btn in enumerate(self._selector_row.controls):
            btn.bgcolor = "#BB86FC" if i == index else "grey700"
            btn.update()
        # Show spinner, hide image
        self._image_control.visible = False
        self._hint_text.visible = False
        self._save_btn.visible = False
        self._status_text.value = ""
        self._status_text.visible = False
        self._spinner.visible = True
        self.update()

        png_path = await asyncio.to_thread(render_cfg_via_api, self._graphs[index])

        self._spinner.visible = False

        if not png_path or not os.path.exists(png_path):
            self._show_status("Failed to render CFG.\nCheck internet connection.")
            return

        self._current_png = png_path
        self._image_control.src = png_path
        self._image_control.visible = True
        self._hint_text.visible = True
        self._save_btn.visible = True
        self._save_status.value = ""
        self.update()

    def _save_image_clicked(self, _):
        import tkinter as tk
        from tkinter import filedialog
        if not self._current_png:
            return
        root = tk.Tk()
        root.withdraw()
        root.attributes("-topmost", True)
        root.lift()
        root.focus_force()
        dest = filedialog.asksaveasfilename(
            title="Save CFG Image",
            defaultextension=".png",
            filetypes=[("PNG Image", "*.png"), ("All Files", "*.*")],
            initialfile="cfg.png",
        )
        root.destroy()
        if not dest:
            return
        try:
            shutil.copy2(self._current_png, dest)
            self._save_status.value = "Saved!"
            self._save_status.color = "green400"
        except Exception as e:
            self._save_status.value = f"Failed: {e}"
            self._save_status.color = "red400"
        self._save_status.update()

    def _open_fullscreen(self):
        if not self._current_png:
            return
        self._fs_image.src = self._current_png
        self._fs_overlay.visible = True
        self.update()

    def _close_fullscreen(self):
        self._fs_overlay.visible = False
        self.update()

    def clear(self):
        self._graphs = []
        self._current_index = 0
        self._current_png = ""
        self._selector_row.controls = []
        self._selector_row.visible = False
        self._hint_text.visible = False
        self._save_btn.visible = False
        self._spinner.visible = False
        self._show_status("// No CFG available yet.")

    def _show_status(self, msg: str):
        self._status_text.value = msg
        self._status_text.visible = True
        self._image_control.visible = False
        self._hint_text.visible = False
        self._save_btn.visible = False
        self._spinner.visible = False
        self._graph_count_text.value = ""
        self.update()
