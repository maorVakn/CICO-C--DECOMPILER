import flet as ft
from communicator import Communicator
from code_viewer import CodeDisplay
from cfg_viewer import CFGDisplay
import constants as c
import os
import asyncio
from datetime import datetime


async def main(page: ft.Page):
    page.title = "CICO .NET Decompiler"
    page.bgcolor = c.BACKGROUND_BLACK
    page.theme_mode = ft.ThemeMode.DARK
    page.window_width = 1100
    page.window_height = 800

    comm = Communicator()
    code_view = CodeDisplay()
    cfg_view = CFGDisplay()
    cfg_view._page = page
    loading_indicator = ft.ProgressBar(visible=False, color=c.PURPLE_BUTTON)

    history = []
    last_result = {"code": "", "cfg": "", "success": False}

    txt_selected_file = ft.Text("No file selected", italic=True, color="grey400", size=11)

    btn_decompile = ft.ElevatedButton(
        "Decompile",
        on_click=lambda _: page.run_task(decompile_clicked),
        disabled=True,
        bgcolor=c.PURPLE_BUTTON,
        color="white",
    )

    async def select_file_clicked(_):
        files = await ft.FilePicker().pick_files(
            dialog_title="Select a .NET executable",
            file_type=ft.FilePickerFileType.CUSTOM,
            allowed_extensions=["exe", "dll"],
        )
        if files:
            file_path = files[0].path
            btn_decompile.data = file_path
            txt_selected_file.value = os.path.basename(file_path)
            btn_decompile.disabled = False
            page.update()

    # ── Tabs ──────────────────────────────────────────────────────────────────
    panel_code = ft.Column([
        ft.Text("📄  C# Source Code", size=14, color=c.PURPLE_BUTTON),
        code_view,
    ], expand=True, visible=True)

    panel_cfg = ft.Column([
        ft.Row([
            ft.Text("🔀  Control Flow Graph", size=14, color=c.PURPLE_BUTTON),
            ft.Container(expand=True),
            cfg_view._save_btn,
            cfg_view._save_status,
        ]),
        cfg_view,
    ], expand=True, visible=False)

    def switch_tab(index):
        panel_code.visible = (index == 0)
        panel_cfg.visible  = (index == 1)
        tab_code.bgcolor = c.PURPLE_BUTTON if index == 0 else "grey800"
        tab_cfg.bgcolor  = c.PURPLE_BUTTON if index == 1 else "grey800"
        panel_code.update(); panel_cfg.update()
        tab_code.update();   tab_cfg.update()

    tab_code = ft.ElevatedButton("📄  C# Source Code", on_click=lambda _: switch_tab(0), bgcolor=c.PURPLE_BUTTON, color="white")
    tab_cfg  = ft.ElevatedButton("🔀  CFG",            on_click=lambda _: switch_tab(1), bgcolor="grey800",      color="white")

    # ── History ───────────────────────────────────────────────────────────────
    history_list = ft.Column(controls=[], spacing=4, scroll=ft.ScrollMode.AUTO)
    history_empty = ft.Text("No saves yet.", italic=True, color="grey600", size=11)

    def load_entry(entry):
        code_view.update_content(entry["code"])
        if entry["cfg"]:
            cfg_view.update_cfg(entry["cfg"])
        else:
            cfg_view.clear()
        switch_tab(0)

    def rebuild_history():
        history_list.controls.clear()
        history_empty.visible = (len(history) == 0)
        for e in reversed(history):
            entry = e
            history_list.controls.append(
                ft.Container(
                    content=ft.Column([
                        ft.Text(entry["name"], size=11, weight=ft.FontWeight.BOLD, color="white"),
                        ft.Text(entry["time"], size=10, color="grey500", italic=True),
                    ], spacing=1),
                    bgcolor="grey800",
                    border_radius=6,
                    padding=ft.padding.symmetric(horizontal=8, vertical=5),
                    on_click=lambda _, e=entry: load_entry(e),
                )
            )
        history_list.update()
        history_empty.update()

    def save_clicked(_):
        if not last_result.get("success"):
            return
        filename = txt_selected_file.value or "Unknown"
        name = os.path.splitext(os.path.splitext(filename)[0])[0]
        entry = {
            "name": name,
            "time": datetime.now().strftime("%H:%M:%S"),
            "code": last_result["code"],
            "cfg":  last_result["cfg"],
        }
        history.append(entry)
        rebuild_history()
        btn_save.bgcolor = "green800"
        btn_save.text = "✓ Saved!"
        btn_save.update()

        async def reset_btn():
            await asyncio.sleep(1.5)
            btn_save.bgcolor = "grey700"
            btn_save.text = "💾  Save"
            btn_save.update()
        page.run_task(reset_btn)

    # ── Decompile ─────────────────────────────────────────────────────────────
    async def decompile_clicked():
        path = btn_decompile.data
        if not path:
            return
        loading_indicator.visible = True
        btn_decompile.disabled = True
        cfg_view.clear()
        last_result["success"] = False
        page.update()

        try:
            response = await asyncio.to_thread(_send_file, path)
            if response and response.get("status_code") == c.OK_CODE:
                code     = response.get("code", "// No code returned")
                cfg_data = response.get("cfg", "")
                last_result["code"] = code
                last_result["cfg"]  = cfg_data
                last_result["success"] = True
                code_view.update_content(code)
                if cfg_data and cfg_data.strip():
                    cfg_view.update_cfg(cfg_data)
            else:
                error_msg = response.get("error") or response.get("code") or "Decompilation failed."
                code_view.update_content(f"Server Error: {error_msg}", is_error=True)
        except Exception as ex:
            code_view.update_content(f"Local Client Error: {ex}", is_error=True)

        loading_indicator.visible = False
        btn_decompile.disabled = False
        page.update()

    def _send_file(path):
        with open(path, "rb") as f:
            file_bytes = f.read()
        return comm.send_request(file_bytes)

    # ── Export ────────────────────────────────────────────────────────────────
    txt_export_status = ft.Text("", size=10, italic=True, color="grey400")

    async def export_clicked(_):
        code = code_view.get_raw_code()
        if not code:
            txt_export_status.value = "Nothing to export."
            txt_export_status.color = "red400"
            page.update()
            return
        save_path = await ft.FilePicker().save_file(
            dialog_title="Save decompiled C# code",
            file_name="decompiled.cs",
            file_type=ft.FilePickerFileType.CUSTOM,
            allowed_extensions=["cs", "txt"],
        )
        if not save_path:
            return
        try:
            with open(save_path, "w", encoding="utf-8") as f:
                f.write(code)
            txt_export_status.value = f"Saved: {os.path.basename(save_path)}"
            txt_export_status.color = "green400"
        except Exception as ex:
            txt_export_status.value = f"Failed: {ex}"
            txt_export_status.color = "red400"
        page.update()

    btn_export = ft.ElevatedButton("Export .cs", on_click=export_clicked, bgcolor=c.PURPLE_BUTTON, color="white")
    btn_save = ft.ElevatedButton("💾  Save to History", on_click=save_clicked, bgcolor="grey700", color="white")

    # ── Sidebar ───────────────────────────────────────────────────────────────
    sidebar = ft.Container(
        content=ft.Column([
            ft.Text("CICO", size=18, weight=ft.FontWeight.BOLD),
            ft.Text(".NET Decompiler", size=11, color="grey400"),
            ft.Divider(),
            ft.ElevatedButton("📂  Select .EXE / .DLL", on_click=select_file_clicked, bgcolor="grey800", color="white"),
            txt_selected_file,
            btn_decompile,
            loading_indicator,
            ft.Divider(),
            ft.Text("Save the decompiled output as a .cs source file.", size=10, italic=True, color="grey400"),
            btn_export,            btn_save,
            txt_export_status,
            ft.Divider(),
            ft.Text("🕓  History", size=12, weight=ft.FontWeight.BOLD, color="grey300"),
            history_empty,
            ft.Container(content=history_list, height=180),
        ], spacing=10, scroll=ft.ScrollMode.AUTO),
        width=260,
        padding=15,
        bgcolor="grey900",
        border_radius=10,
    )

    content_area = ft.Column([
        ft.Row([tab_code, tab_cfg], spacing=5),
        ft.Divider(height=1),
        panel_code,
        panel_cfg,
    ], expand=True)

    page.add(ft.Row([
        sidebar,
        ft.VerticalDivider(width=1),
        content_area,
    ], expand=True))


if __name__ == "__main__":
    ft.app(target=main)
