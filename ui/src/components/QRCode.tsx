import { useMemo } from "react";
import { Box } from "@mui/material";
import qrcode from "qrcode-generator";

const CELL_SIZE = 4;
const MARGIN = 16;

export default function QRCode({
  value,
  label,
  size = 200,
}: {
  value: string;
  label: string;
  size?: number;
}) {
  const src = useMemo(() => {
    const qr = qrcode(0, "M");
    qr.addData(value);
    qr.make();
    return qr.createDataURL(CELL_SIZE, MARGIN);
  }, [value]);

  return (
    <Box
      component="img"
      src={src}
      alt={label}
      width={size}
      height={size}
      sx={{ display: "block", imageRendering: "pixelated" }}
    />
  );
}
