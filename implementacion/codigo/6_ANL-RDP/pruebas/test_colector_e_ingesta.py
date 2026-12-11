"""El colector de WIN-RDP filtra en origen los mismos campos que acepta la ingesta (estan copiados en dos sitios)."""
import pathlib
import re
import unittest

from ingesta import CAMPOS_EVENTO

COLECTOR = pathlib.Path(__file__).resolve().parents[2] / "4.3_WIN-RDP_colector" / "colector.ps1"


@unittest.skipUnless(COLECTOR.exists(), "el colector no esta en esta maquina (solo se comprueba en la laptop)")
class CamposDelColector(unittest.TestCase):
    def test_el_colector_y_la_ingesta_permiten_los_mismos_campos(self):
        lista = re.search(r"\$CamposPermitidos = @\((.*?)\)", COLECTOR.read_text(encoding="utf-8"), re.S).group(1)
        del_colector = set(re.findall(r"'([^']+)'", lista)) | {"event_id", "canal", "record_id", "proveedor"}
        self.assertEqual(CAMPOS_EVENTO, del_colector)


if __name__ == "__main__":
    unittest.main()
