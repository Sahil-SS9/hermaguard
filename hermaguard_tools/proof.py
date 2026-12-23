"""Console-script entry point for the proof tool."""

from ._loader import get_main


main = get_main('proof')


if __name__ == "__main__":
    raise SystemExit(main())
