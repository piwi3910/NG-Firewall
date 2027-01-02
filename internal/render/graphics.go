package render

import (
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/objects"
)

// GraphicsUnit loads the drivers of graphics processors. Nothing else does, because the
// console needs none.
const GraphicsUnit = "kvguard-graphics.service"

func graphics(r *Rendered, c model.Config, _ objects.Contents) {
	if model.UsesGpu(c) {
		r.Units = append(r.Units, Unit{Name: GraphicsUnit, Optional: true})
	}
}
