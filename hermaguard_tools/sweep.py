"""Console-script entry point for the sweep tool."""

from ._loader import get_main


main = get_main('sweep')


if __name__ == "__main__":
    raise SystemExit(main())
