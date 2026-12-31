"""Windows용 exe의 시작점. 더블클릭으로 열었을 때 결과를 읽기 전에 창이 닫히지 않게 한다."""

import sys

from seccheck.cli import main


def opened_by_double_click() -> bool:
    """터미널에서 실행했다면 이 콘솔 창을 쓰는 프로그램(cmd 등)이 더 있다."""
    if sys.platform != "win32" or not sys.stdin or not sys.stdin.isatty():
        return False
    import ctypes

    buffer = (ctypes.c_uint * 8)()
    # 한 파일짜리 exe는 압축을 푸는 프로세스와 본체, 두 개로 돈다.
    return ctypes.windll.kernel32.GetConsoleProcessList(buffer, 8) <= 2


if __name__ == "__main__":
    try:
        code = main()
    except SystemExit as exc:
        code = exc.code
    if opened_by_double_click():
        input("\nEnter를 누르면 창을 닫습니다.")
    sys.exit(code)
